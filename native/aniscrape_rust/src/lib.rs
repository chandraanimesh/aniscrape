use ego_tree::NodeRef;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use scraper::{Html, Node, Selector};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use url::Url;

const SKIP_TAGS: &[&str] = &["script", "style", "noscript", "svg", "template"];
const CHROME_TAGS: &[&str] = &["nav", "aside"];
const BLOCK_TAGS: &[&str] = &[
    "p", "div", "section", "article", "li", "h1", "h2", "h3", "h4", "tr", "td", "th", "blockquote",
];
const UI_CHROME: &[&str] = &[
    "close menu",
    "open menu",
    "toggle navigation",
    "skip to content",
];
const SOCIAL_DOMAINS: &[&str] = &[
    "linkedin.com",
    "twitter.com",
    "x.com",
    "github.com",
    "facebook.com",
    "instagram.com",
    "youtube.com",
];

#[pyfunction]
fn normalize_text_fast(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[pyfunction]
fn content_fingerprint_fast(text: &str) -> String {
    let norm = normalize_text_fast(text).to_lowercase();
    let mut hasher = Sha256::new();
    hasher.update(norm.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn push_unique(vec: &mut Vec<String>, seen: &mut HashSet<String>, val: String) {
    if !val.is_empty() && seen.insert(val.clone()) {
        vec.push(val);
    }
}

fn collect_visible_text(
    node: NodeRef<Node>,
    in_skip: bool,
    in_chrome: bool,
    in_footer: bool,
    main_tokens: &mut Vec<String>,
    footer_tokens: &mut Vec<String>,
) {
    match node.value() {
        Node::Text(t) => {
            if in_skip || in_chrome {
                return;
            }
            let norm = normalize_text_fast(&t.text);
            if norm.is_empty() {
                return;
            }
            let low = norm.to_lowercase();
            if UI_CHROME.iter().any(|c| low == *c) {
                return;
            }
            if in_footer {
                footer_tokens.push(norm);
            } else {
                main_tokens.push(norm);
            }
        }
        Node::Element(el) => {
            let tag = el.name().to_ascii_lowercase();
            let next_skip = in_skip || tag == "head" || tag == "title" || SKIP_TAGS.contains(&tag.as_str());
            let next_chrome = in_chrome || CHROME_TAGS.contains(&tag.as_str());
            let next_footer = in_footer || tag == "footer";
            for child in node.children() {
                collect_visible_text(
                    child,
                    next_skip,
                    next_chrome,
                    next_footer,
                    main_tokens,
                    footer_tokens,
                );
            }
            if !next_skip && !next_chrome && !next_footer && BLOCK_TAGS.contains(&tag.as_str()) {
                if let Some(last) = main_tokens.last() {
                    if last != "\n" {
                        main_tokens.push("\n".to_string());
                    }
                }
            }
        }
        _ => {
            for child in node.children() {
                collect_visible_text(
                    child,
                    in_skip,
                    in_chrome,
                    in_footer,
                    main_tokens,
                    footer_tokens,
                );
            }
        }
    }
}

fn is_inside_excluded(el: scraper::ElementRef) -> bool {
    let mut cur = el.parent();
    while let Some(p) = cur {
        if let Some(pe) = p.value().as_element() {
            let tag = pe.name().to_ascii_lowercase();
            if SKIP_TAGS.contains(&tag.as_str()) || CHROME_TAGS.contains(&tag.as_str()) || tag == "footer" {
                return true;
            }
        }
        cur = p.parent();
    }
    false
}

#[pyfunction]
fn extract_links_fast(py: Python<'_>, html_text: &str, base_url: &str) -> PyResult<Py<PyList>> {
    let doc = Html::parse_document(html_text);
    let sel = Selector::parse("a[href]").unwrap();
    let base = Url::parse(base_url).ok();
    let out = PyList::empty_bound(py);
    let mut seen = HashSet::new();

    for el in doc.select(&sel) {
        if let Some(href) = el.value().attr("href") {
            let trimmed = href.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with("javascript:")
                || trimmed.starts_with("mailto:")
                || trimmed.starts_with("tel:")
            {
                continue;
            }
            let abs = match &base {
                Some(b) => b
                    .join(trimmed)
                    .map(|u| u.to_string())
                    .unwrap_or_else(|_| trimmed.to_string()),
                None => trimmed.to_string(),
            };
            let abs_clean = abs.split('#').next().unwrap_or(&abs).to_string();
            if seen.insert(abs_clean.clone()) {
                let label = el.text().collect::<Vec<_>>().join(" ");
                let d = PyDict::new_bound(py);
                d.set_item("url", abs_clean)?;
                d.set_item("text", normalize_text_fast(&label))?;
                out.append(d)?;
            }
        }
    }
    Ok(out.unbind())
}

#[pyfunction]
fn extract_html_fast(py: Python<'_>, html_text: &str, base_url: &str) -> PyResult<Py<PyDict>> {
    let doc = Html::parse_document(html_text);
    let base = Url::parse(base_url).ok();

    let html_sel = Selector::parse("html").unwrap();
    let title_sel = Selector::parse("title").unwrap();
    let meta_sel = Selector::parse("meta").unwrap();
    let link_sel = Selector::parse("link[href]").unwrap();
    let h_sel = Selector::parse("h1, h2, h3, h4").unwrap();
    let li_sel = Selector::parse("li").unwrap();
    let p_sel = Selector::parse("p").unwrap();
    let table_sel = Selector::parse("table").unwrap();
    let tr_sel = Selector::parse("tr").unwrap();
    let cell_sel = Selector::parse("th, td").unwrap();
    let script_sel = Selector::parse("script").unwrap();
    let a_sel = Selector::parse("a[href]").unwrap();

    let language = doc
        .select(&html_sel)
        .next()
        .and_then(|el| el.value().attr("lang"))
        .map(|s| s.trim().split('-').next().unwrap_or("").to_ascii_lowercase())
        .unwrap_or_default();

    let title = doc
        .select(&title_sel)
        .next()
        .map(|el| normalize_text_fast(&el.text().collect::<Vec<_>>().join(" ")))
        .unwrap_or_default();

    let mut meta_description = String::new();
    let mut og_site_name = String::new();
    let mut og_title = String::new();
    let mut og_description = String::new();

    for el in doc.select(&meta_sel) {
        let content = el.value().attr("content").map(normalize_text_fast).unwrap_or_default();
        if content.is_empty() {
            continue;
        }
        let name = el.value().attr("name").unwrap_or("").trim().to_ascii_lowercase();
        let prop = el.value().attr("property").unwrap_or("").trim().to_ascii_lowercase();
        if name == "description" && meta_description.is_empty() {
            meta_description = content;
        } else if prop == "og:site_name" && og_site_name.is_empty() {
            og_site_name = content;
        } else if prop == "og:title" && og_title.is_empty() {
            og_title = content;
        } else if (prop == "og:description" || prop == "twitter:description" || name == "twitter:description")
            && og_description.is_empty()
        {
            og_description = content;
        }
    }

    let mut canonical_url = String::new();
    let mut icon_url = String::new();
    for el in doc.select(&link_sel) {
        let rel = el.value().attr("rel").unwrap_or("").to_ascii_lowercase();
        let href = el.value().attr("href").unwrap_or("").trim();
        if href.is_empty() {
            continue;
        }
        let abs = match &base {
            Some(b) => b.join(href).map(|u| u.to_string()).unwrap_or_else(|_| href.to_string()),
            None => href.to_string(),
        };
        if canonical_url.is_empty() && rel.split_whitespace().any(|t| t == "canonical") {
            canonical_url = abs.split('#').next().unwrap_or(&abs).to_string();
        } else if icon_url.is_empty() && rel.contains("icon") {
            icon_url = abs;
        }
    }

    let mut headings: Vec<String> = Vec::new();
    let mut md_blocks: Vec<String> = Vec::new();
    for el in doc.select(&h_sel) {
        if is_inside_excluded(el) {
            continue;
        }
        let txt = normalize_text_fast(&el.text().collect::<Vec<_>>().join(" "));
        if !txt.is_empty() {
            headings.push(txt.clone());
            let lvl = match el.value().name() {
                "h1" => "#",
                "h2" => "##",
                "h3" => "###",
                _ => "####",
            };
            md_blocks.push(format!("{} {}", lvl, txt));
        }
    }

    let mut list_items: Vec<String> = Vec::new();
    for el in doc.select(&li_sel) {
        if is_inside_excluded(el) {
            continue;
        }
        let txt = normalize_text_fast(&el.text().collect::<Vec<_>>().join(" "));
        if !txt.is_empty() {
            list_items.push(txt.clone());
            md_blocks.push(format!("- {}", txt));
        }
    }

    let mut paragraphs: Vec<String> = Vec::new();
    for el in doc.select(&p_sel) {
        if is_inside_excluded(el) {
            continue;
        }
        let txt = normalize_text_fast(&el.text().collect::<Vec<_>>().join(" "));
        if !txt.is_empty() {
            paragraphs.push(txt.clone());
            md_blocks.push(txt);
        }
    }

    for tbl in doc.select(&table_sel) {
        if is_inside_excluded(tbl) {
            continue;
        }
        for row in tbl.select(&tr_sel) {
            let cells: Vec<String> = row
                .select(&cell_sel)
                .map(|c| normalize_text_fast(&c.text().collect::<Vec<_>>().join(" ")))
                .collect();
            if !cells.is_empty() {
                md_blocks.push(format!("| {} |", cells.join(" | ")));
            }
        }
    }

    let mut jsonld_raw: Vec<String> = Vec::new();
    let mut script_urls: Vec<String> = Vec::new();
    let mut seen_scripts = HashSet::new();
    for el in doc.select(&script_sel) {
        if let Some(src) = el.value().attr("src") {
            let trimmed = src.trim();
            if !trimmed.is_empty() {
                let abs = match &base {
                    Some(b) => b.join(trimmed).map(|u| u.to_string()).unwrap_or_else(|_| trimmed.to_string()),
                    None => trimmed.to_string(),
                };
                let abs_clean = abs.split('#').next().unwrap_or(&abs).to_string();
                push_unique(&mut script_urls, &mut seen_scripts, abs_clean);
            }
        }
        let stype = el.value().attr("type").unwrap_or("").to_ascii_lowercase();
        if stype.contains("ld+json") {
            let raw = el.text().collect::<Vec<_>>().join("").trim().to_string();
            if !raw.is_empty() {
                jsonld_raw.push(raw);
            }
        }
    }

    let mut link_urls: Vec<String> = Vec::new();
    let mut seen_links = HashSet::new();
    let mut mailto_links: Vec<String> = Vec::new();
    let mut seen_mail = HashSet::new();
    let mut tel_links: Vec<String> = Vec::new();
    let mut seen_tel = HashSet::new();
    let mut social_urls: Vec<String> = Vec::new();
    let mut seen_social = HashSet::new();

    for el in doc.select(&a_sel) {
        let href = el.value().attr("href").unwrap_or("").trim();
        if href.is_empty() {
            continue;
        }
        let low = href.to_ascii_lowercase();
        if low.starts_with("mailto:") {
            let addr = href[7..].split('?').next().unwrap_or("").trim().to_string();
            push_unique(&mut mailto_links, &mut seen_mail, addr);
        } else if low.starts_with("tel:") {
            let num = href[4..].split('?').next().unwrap_or("").trim().to_string();
            push_unique(&mut tel_links, &mut seen_tel, num);
        } else if !href.starts_with('#') && !low.starts_with("javascript:") {
            let abs = match &base {
                Some(b) => b.join(href).map(|u| u.to_string()).unwrap_or_else(|_| href.to_string()),
                None => href.to_string(),
            };
            let abs_clean = abs.split('#').next().unwrap_or(&abs).to_string();
            let host = Url::parse(&abs_clean)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
                .unwrap_or_default();
            if SOCIAL_DOMAINS.iter().any(|d| host.contains(d)) {
                push_unique(&mut social_urls, &mut seen_social, abs_clean);
            } else {
                push_unique(&mut link_urls, &mut seen_links, abs_clean);
            }
        }
    }

    let mut main_tokens: Vec<String> = Vec::new();
    let mut footer_tokens: Vec<String> = Vec::new();
    collect_visible_text(
        *doc.root_element(),
        false,
        false,
        false,
        &mut main_tokens,
        &mut footer_tokens,
    );
    let clean_text = normalize_text_fast(&main_tokens.join(" "));
    let footer_text = normalize_text_fast(&footer_tokens.join(" "));

    let out = PyDict::new_bound(py);
    out.set_item("language", language)?;
    out.set_item("title", title)?;
    out.set_item("meta_description", meta_description)?;
    out.set_item("og_site_name", og_site_name)?;
    out.set_item("og_title", og_title)?;
    out.set_item("og_description", og_description)?;
    out.set_item("icon_url", icon_url)?;
    out.set_item("canonical_url", canonical_url)?;
    out.set_item("headings", headings)?;
    out.set_item("list_items", list_items)?;
    out.set_item("links", link_urls)?;
    out.set_item("script_urls", script_urls)?;
    out.set_item("mailto_links", mailto_links)?;
    out.set_item("tel_links", tel_links)?;
    out.set_item("social_urls", social_urls)?;
    out.set_item("paragraphs", paragraphs)?;
    out.set_item("jsonld_raw", jsonld_raw)?;
    out.set_item("footer_text", footer_text)?;
    out.set_item("clean_text", clean_text)?;
    out.set_item("clean_markdown", md_blocks.join("\n\n"))?;
    Ok(out.unbind())
}

#[pymodule]
fn aniscrape_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(normalize_text_fast, m)?)?;
    m.add_function(wrap_pyfunction!(content_fingerprint_fast, m)?)?;
    m.add_function(wrap_pyfunction!(extract_links_fast, m)?)?;
    m.add_function(wrap_pyfunction!(extract_html_fast, m)?)?;
    Ok(())
}
