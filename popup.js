// ============================================================
// UNIVERSAL DATA SCRAPER PRO (v2.2) - WORLDWIDE ADAPTIVE ENGINE
// Architecture: Universal Floating Dock + Deep Domain Parsers + Quality-Weighted Clustering
// Handles: MakeMyTrip (22 fields), Amazon, Flipkart, Naukri, Booking.com, Airbnb,
//          Schema.org JSON-LD, and ANY dynamic modern website in the world.
// ============================================================

// ------------------------------------------------------------
// STATUS REPORTER (Popup UI)
// ------------------------------------------------------------
function setStatus(text, isError = false) {
  const box = document.getElementById('statusBox');
  if (!box) return;
  box.style.display = 'block';
  box.style.background = isError ? '#450a0a' : '#042f2e';
  box.style.color = isError ? '#f87171' : '#2dd4bf';
  box.style.borderColor = isError ? '#991b1b' : '#0d9488';
  box.innerText = text;
}

// ------------------------------------------------------------
// SAFE TAB QUERY (Guards against chrome:// system pages)
// ------------------------------------------------------------
async function getActiveTabSafely() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.id) {
      setStatus("Active browser tab nahi mila!", true);
      return null;
    }
    const url = tab.url || "";
    if (
      url.startsWith('chrome://') || 
      url.startsWith('edge://') || 
      url.startsWith('about:') || 
      url.startsWith('https://chromewebstore.google.com') ||
      url.startsWith('view-source:')
    ) {
      setStatus("⚠️ Chrome system pages (chrome://) par scraper nahi chal sakta. Kripya koi real website open karein (e.g. Amazon, MMT, Flipkart, etc.)!", true);
      return null;
    }
    return tab;
  } catch (err) {
    setStatus("Tab access error: " + err.message, true);
    return null;
  }
}

// ------------------------------------------------------------
// POPUP DOWNLOAD HELPER (Browser-level downloads API)
// ------------------------------------------------------------
function downloadFile(content, filename, mimeType) {
  const blob = new Blob([content], { type: `${mimeType};charset=utf-8;` });
  const url = URL.createObjectURL(blob);
  chrome.downloads.download({ url, filename, saveAs: false }, () => {
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  });
}

// ============================================================
// CORE FEATURE 1: IN-PAGE FLOATING SCRAPER DOCK
// Runs directly in the webpage DOM. Completely immune to popup closure!
// Works on MakeMyTrip, Amazon, Flipkart, Booking.com, and ANY website.
// ============================================================
async function launchInPageDock() {
  const tab = await getActiveTabSafely();
  if (!tab) return;

  setStatus("In-Page Dock inject ho raha hai...");

  chrome.scripting.executeScript({
    target: { tabId: tab.id },
    function: () => {
      // Toggle if already exists
      const existing = document.getElementById('universal-scraper-dock-container');
      if (existing) {
        existing.style.display = existing.style.display === 'none' ? 'block' : 'none';
        return;
      }

      // Create Floating Dock
      const dock = document.createElement('div');
      dock.id = 'universal-scraper-dock-container';
      dock.style.cssText = `
        position: fixed !important;
        bottom: 24px !important;
        right: 24px !important;
        width: 340px !important;
        background: #0f172a !important;
        color: #f8fafc !important;
        border: 2px solid #38bdf8 !important;
        border-radius: 12px !important;
        box-shadow: 0 12px 36px rgba(0,0,0,0.7) !important;
        z-index: 2147483647 !important;
        font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif !important;
        padding: 14px !important;
        box-sizing: border-box !important;
        user-select: none !important;
      `;

      dock.innerHTML = `
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px; border-bottom:1px solid #334155; padding-bottom:6px;">
          <div style="font-size:13px; font-weight:bold; color:#38bdf8; display:flex; align-items:center; gap:6px;">
            <span>⚡</span> Scraper Control Dock
          </div>
          <button id="dock-close-btn" style="background:transparent; border:none; color:#94a3b8; font-size:16px; cursor:pointer; padding:0 4px;">✕</button>
        </div>
        <div id="dock-status" style="font-size:11px; color:#cbd5e1; margin-bottom:10px; line-height:1.4;">
          Detected: <strong id="dock-detected-type" style="color:#2dd4bf;">Detecting...</strong><br>
          Loaded Items: <strong id="dock-count" style="color:#facc15;">0</strong>
        </div>
        <div style="display:flex; flex-direction:column; gap:6px;">
          <button id="dock-scroll-btn" style="background:#2563eb; color:#fff; border:none; padding:8px; border-radius:6px; font-size:11px; font-weight:bold; cursor:pointer; display:flex; justify-content:center; align-items:center; gap:6px;">
            <span>🔄</span> Auto-Scroll & Load More
          </button>
          <div style="display:grid; grid-template-columns:1fr 1fr; gap:6px;">
            <button id="dock-export-csv" style="background:#059669; color:#fff; border:none; padding:8px; border-radius:6px; font-size:11px; font-weight:bold; cursor:pointer;">
              📊 Export CSV
            </button>
            <button id="dock-export-json" style="background:#7c3aed; color:#fff; border:none; padding:8px; border-radius:6px; font-size:11px; font-weight:bold; cursor:pointer;">
              💾 Export JSON
            </button>
          </div>
        </div>
        <div style="font-size:9px; color:#64748b; margin-top:8px; text-align:center;">
          Running inside webpage • Immune to popup closing
        </div>
      `;

      document.body.appendChild(dock);

      // In-Page Universal Helpers
      function inPageDownload(content, filename, mimeType) {
        const blob = new Blob([content], { type: `${mimeType};charset=utf-8;` });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.style.display = 'none';
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        setTimeout(() => {
          document.body.removeChild(a);
          URL.revokeObjectURL(url);
        }, 3000);
      }

      function clean(val) {
        return (val || "").replace(/\s+/g, ' ').trim();
      }

      function escapeCsv(val) {
        if (val === null || val === undefined) return '""';
        return `"${String(val).replace(/"/g, '""').replace(/\r?\n/g, ' ').trim()}"`;
      }

      function getImgSrc(el) {
        const img = el.querySelector('img');
        if (!img) return "N/A";
        return img.getAttribute('data-src') ||
               img.getAttribute('data-original') ||
               img.getAttribute('data-lazy-src') ||
               img.getAttribute('data-url') ||
               img.src || "N/A";
      }

      function extractPrice(text) {
        const match = text.match(/(?:[₹$€£¥]|rs\.?|inr|usd|eur)\s?[\d,]+(?:\.\d+)?/i);
        return match ? match[0] : "N/A";
      }

      // Universal Item Detection
      function detectItems() {
        const host = window.location.hostname;
        if (host.includes('makemytrip.com')) {
          const cards = document.querySelectorAll('[id^="Listing_hotel_"], .listingRowOuter, [class*="hotelCard"]');
          document.getElementById('dock-detected-type').innerText = "MakeMyTrip Hotels";
          document.getElementById('dock-count').innerText = `${cards.length} hotels found`;
          return { type: 'mmt', count: cards.length };
        } else if (host.includes('amazon')) {
          const cards = document.querySelectorAll('[data-component-type="s-search-result"]');
          document.getElementById('dock-detected-type').innerText = "Amazon Search";
          document.getElementById('dock-count').innerText = `${cards.length} products found`;
          return { type: 'amazon', count: cards.length };
        } else if (host.includes('flipkart.com')) {
          const cards = document.querySelectorAll('div[data-id], ._1AtVbE, ._75nlfW');
          document.getElementById('dock-detected-type').innerText = "Flipkart Products";
          document.getElementById('dock-count').innerText = `${cards.length} items found`;
          return { type: 'flipkart', count: cards.length };
        } else if (host.includes('naukri.com') || host.includes('unstop.com') || host.includes('indeed.com')) {
          const cards = document.querySelectorAll('.jobTuple, .srp-jobtuple-wrapper, .job-card, [class*="jobTuple"], [class*="job-card"]');
          document.getElementById('dock-detected-type').innerText = "Job Portal Listings";
          document.getElementById('dock-count').innerText = `${cards.length} jobs found`;
          return { type: 'jobs', count: cards.length };
        } else {
          // Universal Grid Candidates
          const candidates = Array.from(document.querySelectorAll('div, article, li, section')).filter(el => {
            return el.offsetHeight >= 90 && el.offsetWidth >= 140 && clean(el.innerText).length > 20;
          });
          document.getElementById('dock-detected-type').innerText = "Universal Page Cards";
          document.getElementById('dock-count').innerText = `${candidates.length} cards detected`;
          return { type: 'universal', count: candidates.length };
        }
      }

      detectItems();

      // Close Button
      document.getElementById('dock-close-btn').addEventListener('click', () => {
        dock.style.display = 'none';
      });

      // Auto-Scroll Button
      document.getElementById('dock-scroll-btn').addEventListener('click', async () => {
        const btn = document.getElementById('dock-scroll-btn');
        btn.innerText = "⏳ Auto-Scrolling...";
        btn.style.opacity = '0.7';

        for (let i = 0; i < 5; i++) {
          window.scrollTo({ top: document.body.scrollHeight * 0.85, behavior: 'smooth' });
          await new Promise(r => setTimeout(r, 1400));
          detectItems();
        }

        btn.innerHTML = "<span>🔄</span> Auto-Scroll & Load More";
        btn.style.opacity = '1';
      });

      // Universal Extract Engine for Floating Dock
      function extractUniversalData() {
        const host = window.location.hostname;

        // 1. MAKEMYTRIP
        if (host.includes('makemytrip.com')) {
          const cards = Array.from(document.querySelectorAll('[id^="Listing_hotel_"], .listingRowOuter'));
          return cards.map(card => {
            const id = card.querySelector('.imgGalleryCont')?.id || card.id || "";
            const name = clean(card.querySelector('[itemprop="name"] a span, [itemprop="name"]')?.innerText || "");
            let url = card.querySelector('[itemprop="name"] a')?.getAttribute('href') || "";
            if (url && !url.startsWith('http')) {
              try { url = new URL(url, window.location.origin).href; } catch(e){}
            }
            const star = card.querySelector('[itemprop="starRating"] [itemprop="ratingValue"]')?.getAttribute('data-content') || "";
            const userRating = clean(card.querySelector('#hlistpg_hotel_user_rating [itemprop="ratingValue"]')?.innerText || "");
            const revCount = clean(card.querySelector('[itemprop="reviewCount"]')?.innerText || "");
            const loc = clean(card.querySelector('[itemprop="address"]')?.innerText || "");
            const cat = clean(card.querySelector('.pc__hotelCategoryPerNew')?.innerText || "");
            const origPrice = clean(card.querySelector('#hlistpg_hotel_cut_price')?.innerText || "");
            const offerPrice = clean(card.querySelector('#hlistpg_hotel_shown_price')?.innerText || "");
            const taxes = clean(Array.from(card.querySelectorAll('p')).find(p => p.innerText.toLowerCase().includes('taxes'))?.innerText || "");
            const incl = clean(Array.from(card.querySelectorAll('.pc__inclusionPerNew, .pc__inclusionPerNew2')).map(el => el.innerText).join(' | '));
            const desc = clean(card.querySelector('#DontRemoveLLMContentBySEO_persuasions .pc__html')?.innerText || "");

            return {
              "Hotel ID": id,
              "Hotel Name": name,
              "Offer Price": offerPrice,
              "Original Price": origPrice,
              "Taxes": taxes,
              "Star Rating": star,
              "User Rating": userRating,
              "Reviews": revCount,
              "Location": loc,
              "Category": cat,
              "Inclusions": incl,
              "Description": desc,
              "URL": url || window.location.href
            };
          }).filter(h => h["Hotel Name"].length > 2);
        }

        // 2. AMAZON
        if (host.includes('amazon')) {
          const cards = Array.from(document.querySelectorAll('[data-component-type="s-search-result"]'));
          return cards.map(card => {
            const title = clean(card.querySelector('h2 a span, h2 span, .a-size-medium')?.innerText || "");
            const price = clean(card.querySelector('.a-price .a-offscreen, .a-price-whole')?.innerText || "N/A");
            const struck = clean(card.querySelector('.a-text-price .a-offscreen')?.innerText || "N/A");
            const rating = clean(card.querySelector('i.a-icon-star span.a-icon-alt')?.innerText?.match(/([0-5](?:\.\d)?)/)?.[1] || "N/A");
            const reviews = clean(card.querySelector('span[aria-label*="ratings"], a[href*="#customerReviews"]')?.innerText || "N/A");
            let link = card.querySelector('h2 a')?.getAttribute('href') || "";
            if (link && !link.startsWith('http')) {
              try { link = new URL(link, window.location.origin).href; } catch(e){}
            }
            const img = getImgSrc(card);
            return {
              "Title": title,
              "Price": price,
              "Original_Price": struck,
              "Rating": rating,
              "Reviews": reviews,
              "Link": link || window.location.href,
              "Image": img
            };
          }).filter(p => p.Title.length > 3);
        }

        // 3. FLIPKART
        if (host.includes('flipkart.com')) {
          const cards = Array.from(document.querySelectorAll('div[data-id], ._1AtVbE, ._75nlfW'));
          return cards.map(card => {
            const title = clean(card.querySelector('div[class*="title"], div[class*="name"], a[class*="title"], ._4rR01T, .s1Q9rs, .WKTcLC')?.innerText || "");
            const price = extractPrice(card.innerText);
            const rating = clean(card.querySelector('div[class*="rating"], ._3LWZlK')?.innerText || "N/A");
            const img = getImgSrc(card);
            const linkEl = card.querySelector('a[href]');
            let link = linkEl?.getAttribute('href') || "";
            if (link && !link.startsWith('http')) {
              try { link = new URL(link, window.location.origin).href; } catch(e){}
            }
            return {
              "Title": title,
              "Price": price,
              "Rating": rating,
              "Link": link || window.location.href,
              "Image": img
            };
          }).filter(p => p.Title.length > 3);
        }

        // 4. JOB SITES
        if (host.includes('naukri.com') || host.includes('unstop.com') || host.includes('indeed.com')) {
          const cards = Array.from(document.querySelectorAll('.jobTuple, .srp-jobtuple-wrapper, .job-card, [class*="jobTuple"], [class*="job-card"]'));
          return cards.map(card => {
            const title = clean(card.querySelector('.title, [class*="title"], h2, h3, a')?.innerText || "N/A");
            const company = clean(card.querySelector('.company, [class*="company"], .comp-name')?.innerText || "N/A");
            const location = clean(card.querySelector('.loc, [class*="loc"], span[title*="Location"]')?.innerText || "N/A");
            const expSalary = clean(card.querySelector('.exp, [class*="exp"], .salary, [class*="salary"]')?.innerText || "N/A");
            const link = card.querySelector('a')?.href || window.location.href;
            return {
              "Job Title": title,
              "Company": company,
              "Location": location,
              "Experience/Salary": expSalary,
              "Link": link
            };
          }).filter(j => j["Job Title"] !== "N/A" && j["Job Title"].length > 2);
        }

        // 5. UNIVERSAL VISUAL DOM CLUSTERING (Negative Filter Sidebars + Quality Score)
        const blacklist = [
          'aside', 'nav', 'header', 'footer',
          '[id*="sidebar"]', '[id*="refinement"]', '[id*="filter"]', '[id*="facet"]',
          '[class*="sidebar"]', '[class*="filter"]', '[class*="facet"]', '#s-refinements'
        ].join(', ');

        const blacklisted = new Set(document.querySelectorAll(blacklist));
        const containers = Array.from(document.querySelectorAll('div, section, ul, ol, main'));
        let clusters = [];

        for (const c of containers) {
          if (blacklisted.has(c) || c.closest(blacklist)) continue;
          const children = Array.from(c.children).filter(el => {
            return el.offsetHeight >= 90 && el.offsetWidth >= 140 && clean(el.innerText).length > 20;
          });
          if (children.length >= 3) {
            let imgCount = 0, priceCount = 0;
            children.forEach(ch => {
              if (ch.querySelector('img')) imgCount++;
              if (extractPrice(ch.innerText) !== "N/A") priceCount++;
            });
            const score = children.length * (1.0 + (imgCount / children.length * 4.0) + (priceCount / children.length * 3.0));
            clusters.push({ children, score });
          }
        }

        clusters.sort((a, b) => b.score - a.score);

        if (clusters.length > 0) {
          return clusters[0].children.map(item => {
            const titleEl = item.querySelector('h1, h2, h3, h4, [class*="title"], [class*="name"], a');
            const title = clean(titleEl?.innerText || "Item");
            const price = extractPrice(item.innerText);
            const img = getImgSrc(item);
            const link = item.querySelector('a')?.href || window.location.href;
            const snippet = clean(item.innerText).substring(0, 150);
            return {
              "Title": title,
              "Price": price,
              "Link": link,
              "Image": img,
              "Snippet": snippet
            };
          }).filter(i => i.Title.length > 3);
        }

        // 6. ULTIMATE FALLBACK: Headings & Links
        const links = Array.from(document.querySelectorAll('a[href]')).filter(a => clean(a.innerText).length > 4);
        return links.slice(0, 150).map(a => ({
          "Title": clean(a.innerText),
          "Link": a.href
        }));
      }

      // Export CSV Button Handler
      document.getElementById('dock-export-csv').addEventListener('click', () => {
        const data = extractUniversalData();
        if (data.length === 0) {
          return alert("Screen par koi cards detect nahi hue! Thoda scroll karein.");
        }
        const headers = Object.keys(data[0]);
        let csv = headers.join(",") + "\n";
        data.forEach(row => {
          csv += headers.map(h => escapeCsv(row[h])).join(",") + "\n";
        });
        const fn = `Scraped_${window.location.hostname.replace(/[^a-zA-Z0-9]/g, '_')}_${Date.now()}.csv`;
        inPageDownload(csv, fn, 'text/csv');
      });

      // Export JSON Button Handler
      document.getElementById('dock-export-json').addEventListener('click', () => {
        const data = extractUniversalData();
        if (data.length === 0) {
          return alert("Screen par koi cards detect nahi hue! Thoda scroll karein.");
        }
        const fn = `Scraped_${window.location.hostname.replace(/[^a-zA-Z0-9]/g, '_')}_${Date.now()}.json`;
        inPageDownload(JSON.stringify(data, null, 2), fn, 'application/json');
      });
    }
  }, () => {
    setStatus("Floating Dock Active! Webpage ke bottom-right par dekhein.");
  });
}

// ============================================================
// CORE FEATURE 2: 1-CLICK UNIVERSAL SMART SCRAPER
// Auto-detects domain, runs progressive auto-scroll, extracts
// structured cards, and initiates dual in-page + popup download!
// ============================================================
async function runUniversalSmartScrape() {
  const tab = await getActiveTabSafely();
  if (!tab) return;

  setStatus("Smart Auto-Scraper chal raha hai (Auto-scrolling)...");

  chrome.scripting.executeScript({
    target: { tabId: tab.id },
    function: async () => {
      function inPageDownload(content, filename, mimeType) {
        const blob = new Blob([content], { type: `${mimeType};charset=utf-8;` });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.style.display = 'none';
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        setTimeout(() => {
          document.body.removeChild(a);
          URL.revokeObjectURL(url);
        }, 3000);
      }

      function clean(val) {
        return (val || "").replace(/\s+/g, ' ').trim();
      }

      function escapeCsv(val) {
        if (val === null || val === undefined) return '""';
        return `"${String(val).replace(/"/g, '""').replace(/\r?\n/g, ' ').trim()}"`;
      }

      function getImgSrc(el) {
        const img = el.querySelector('img');
        if (!img) return "N/A";
        return img.getAttribute('data-src') ||
               img.getAttribute('data-original') ||
               img.getAttribute('data-lazy-src') ||
               img.getAttribute('data-url') ||
               img.src || "N/A";
      }

      function extractPrice(text) {
        const match = text.match(/(?:[₹$€£¥]|rs\.?|inr|usd|eur)\s?[\d,]+(?:\.\d+)?/i);
        return match ? match[0] : "N/A";
      }

      // Universal 3-Round Auto-Scroll to trigger lazy-loaded cards/images
      for (let r = 0; r < 3; r++) {
        window.scrollTo({ top: document.body.scrollHeight * (0.6 + r * 0.15), behavior: 'smooth' });
        await new Promise(res => setTimeout(res, 900));
      }

      const host = window.location.hostname;

      // 1. AMAZON ADAPTER
      if (host.includes('amazon')) {
        const cards = Array.from(document.querySelectorAll('[data-component-type="s-search-result"]'));
        if (cards.length > 0) {
          let csv = "Title,Price,Original_Price,Rating,Reviews,Link,Image\n";
          cards.forEach(card => {
            const title = clean(card.querySelector('h2 a span, h2 span, .a-size-medium')?.innerText || "");
            const price = clean(card.querySelector('.a-price .a-offscreen, .a-price-whole')?.innerText || "N/A");
            const struck = clean(card.querySelector('.a-text-price .a-offscreen')?.innerText || "N/A");
            const rating = clean(card.querySelector('i.a-icon-star span.a-icon-alt')?.innerText?.match(/([0-5](?:\.\d)?)/)?.[1] || "N/A");
            const reviews = clean(card.querySelector('span[aria-label*="ratings"], a[href*="#customerReviews"]')?.innerText || "N/A");
            let link = card.querySelector('h2 a')?.getAttribute('href') || "";
            if (link && !link.startsWith('http')) {
              try { link = new URL(link, window.location.origin).href; } catch(e){}
            }
            const img = getImgSrc(card);
            if (title && title.length > 3) {
              csv += [title, price, struck, rating, reviews, link, img].map(escapeCsv).join(",") + "\n";
            }
          });
          const fn = `Amazon_${Date.now()}.csv`;
          inPageDownload(csv, fn, 'text/csv');
          return { type: 'Amazon Products', count: cards.length, filename: fn };
        }
      }

      // 2. MAKEMYTRIP ADAPTER
      if (host.includes('makemytrip.com')) {
        const cards = Array.from(document.querySelectorAll('[id^="Listing_hotel_"], .listingRowOuter'));
        if (cards.length > 0) {
          let csv = "Hotel_Name,Offer_Price,Original_Price,Location,Rating,Hotel_URL\n";
          cards.forEach(card => {
            const name = clean(card.querySelector('[itemprop="name"] a span, [itemprop="name"]')?.innerText || "");
            const offerPrice = clean(card.querySelector('#hlistpg_hotel_shown_price')?.innerText || "");
            const origPrice = clean(card.querySelector('#hlistpg_hotel_cut_price')?.innerText || "");
            const loc = clean(card.querySelector('[itemprop="address"]')?.innerText || "");
            const rating = clean(card.querySelector('#hlistpg_hotel_user_rating [itemprop="ratingValue"]')?.innerText || "");
            let url = card.querySelector('[itemprop="name"] a')?.getAttribute('href') || "";
            if (url && !url.startsWith('http')) {
              try { url = new URL(url, window.location.origin).href; } catch(e){}
            }
            if (name) {
              csv += [name, offerPrice, origPrice, loc, rating, url].map(escapeCsv).join(",") + "\n";
            }
          });
          const fn = `MMT_Hotels_${Date.now()}.csv`;
          inPageDownload(csv, fn, 'text/csv');
          return { type: 'MakeMyTrip Hotels', count: cards.length, filename: fn };
        }
      }

      // 3. FLIPKART ADAPTER
      if (host.includes('flipkart.com')) {
        const cards = Array.from(document.querySelectorAll('div[data-id], ._1AtVbE, ._75nlfW'));
        if (cards.length > 0) {
          let csv = "Title,Price,Rating,Link,Image\n";
          let count = 0;
          cards.forEach(card => {
            const title = clean(card.querySelector('div[class*="title"], div[class*="name"], a[class*="title"], ._4rR01T, .s1Q9rs, .WKTcLC')?.innerText || "");
            const price = extractPrice(card.innerText);
            const rating = clean(card.querySelector('div[class*="rating"], ._3LWZlK')?.innerText || "N/A");
            const img = getImgSrc(card);
            const linkEl = card.querySelector('a[href]');
            let link = linkEl?.getAttribute('href') || "";
            if (link && !link.startsWith('http')) {
              try { link = new URL(link, window.location.origin).href; } catch(e){}
            }
            if (title && title.length > 3) {
              count++;
              csv += [title, price, rating, link, img].map(escapeCsv).join(",") + "\n";
            }
          });
          if (count > 0) {
            const fn = `Flipkart_${Date.now()}.csv`;
            inPageDownload(csv, fn, 'text/csv');
            return { type: 'Flipkart Products', count, filename: fn };
          }
        }
      }

      // 4. QUALITY-WEIGHTED VISUAL CLUSTERING (Excludes sidebars, menus, and filters)
      const blacklist = [
        'aside', 'nav', 'header', 'footer',
        '[id*="sidebar"]', '[id*="refinement"]', '[id*="filter"]', '[id*="facet"]',
        '[class*="sidebar"]', '[class*="filter"]', '[class*="facet"]', '#s-refinements'
      ].join(', ');

      const blacklisted = new Set(document.querySelectorAll(blacklist));
      const containers = Array.from(document.querySelectorAll('div, section, ul, ol, main'));
      let clusters = [];

      for (const c of containers) {
        if (blacklisted.has(c) || c.closest(blacklist)) continue;
        const children = Array.from(c.children).filter(el => {
          return el.offsetHeight >= 90 && el.offsetWidth >= 140 && clean(el.innerText).length > 20;
        });
        if (children.length >= 3) {
          let imgCount = 0, priceCount = 0;
          children.forEach(ch => {
            if (ch.querySelector('img')) imgCount++;
            if (extractPrice(ch.innerText) !== "N/A") priceCount++;
          });
          const score = children.length * (1.0 + (imgCount / children.length * 4.0) + (priceCount / children.length * 3.0));
          clusters.push({ children, score });
        }
      }

      clusters.sort((a, b) => b.score - a.score);

      if (clusters.length > 0) {
        const topCluster = clusters[0];
        let csv = "Title,Price,Link,Image,Snippet\n";
        let count = 0;

        topCluster.children.forEach(item => {
          const titleEl = item.querySelector('h1, h2, h3, h4, [class*="title"], [class*="name"], a');
          const title = clean(titleEl?.innerText || "Item");
          const price = extractPrice(item.innerText);
          const link = item.querySelector('a')?.href || window.location.href;
          const img = getImgSrc(item);
          const snippet = clean(item.innerText).substring(0, 150);

          if (title && title.length > 3) {
            count++;
            csv += [title, price, link, img, snippet].map(escapeCsv).join(",") + "\n";
          }
        });

        const fn = `Universal_${Date.now()}.csv`;
        inPageDownload(csv, fn, 'text/csv');
        return { type: 'Universal Grid Cards', count, filename: fn };
      }

      // 5. ULTIMATE FALLBACK: Hyperlinked Headings
      const links = Array.from(document.querySelectorAll('a[href]')).filter(a => clean(a.innerText).length > 4);
      let csv = "Text,Link\n";
      links.slice(0, 150).forEach(a => {
        csv += [clean(a.innerText), a.href].map(escapeCsv).join(",") + "\n";
      });
      const fn = `Page_Links_${Date.now()}.csv`;
      inPageDownload(csv, fn, 'text/csv');
      return { type: 'Page Links', count: links.length, filename: fn };
    }
  }, (results) => {
    if (results && results[0]?.result) {
      const res = results[0].result;
      setStatus(`✅ [${res.type}] se ${res.count} items extract ho gaye!`);
    } else {
      setStatus("Scraping complete ho gayi.", false);
    }
  });
}

// ============================================================
// CORE FEATURE 3: DEEP MAKEMYTRIP & HOTEL PRO (22 Fields)
// ============================================================
async function runMmtHotelExtractor() {
  const tab = await getActiveTabSafely();
  if (!tab) return;

  setStatus("MakeMyTrip 22-Column Extractor chal raha hai...");

  chrome.scripting.executeScript({
    target: { tabId: tab.id },
    function: async () => {
      function inPageDownload(content, filename, mimeType) {
        const blob = new Blob([content], { type: `${mimeType};charset=utf-8;` });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.style.display = 'none';
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        setTimeout(() => {
          document.body.removeChild(a);
          URL.revokeObjectURL(url);
        }, 3000);
      }

      function clean(val) {
        return (val || "").replace(/\s+/g, " ").trim();
      }

      function escapeCsv(val) {
        if (val === null || val === undefined) return '""';
        return `"${String(val).replace(/"/g, '""').replace(/\r?\n/g, ' ').trim()}"`;
      }

      function getParam(key) {
        return new URLSearchParams(window.location.search).get(key) || "";
      }

      const searchLocation = clean(decodeURIComponent(getParam("searchText") || getParam("city") || "Hotels"));
      const checkIn = getParam("checkin") || "date";
      const checkOut = getParam("checkout") || "date";

      // Progressive Auto-Scroll
      for (let round = 1; round <= 5; round++) {
        window.scrollTo({ top: document.body.scrollHeight, behavior: "smooth" });
        await new Promise(r => setTimeout(r, 1400));
      }

      const cards = Array.from(document.querySelectorAll('[id^="Listing_hotel_"], .listingRowOuter'));
      if (cards.length === 0) {
        alert("MakeMyTrip Results page par hotels loaded nahi hain! Kripya page refresh karein.");
        return { count: 0 };
      }

      const headers = [
        "Search Location", "Check-in", "Check-out", "Hotel ID", "Hotel Name",
        "Hotel URL", "Star Rating", "User Rating", "Rating Label", "Review Count",
        "Location", "Distance Info", "Hotel Category", "Original Price", "Offer Price",
        "Taxes", "Price Type", "Inclusions", "Description", "Photos", "Source URL", "Scraped At"
      ];

      let csv = headers.join(",") + "\n";
      let extractedCount = 0;

      cards.forEach(card => {
        const hotelId = card.querySelector(".imgGalleryCont")?.id || card.id || "";
        const hotelName = clean(card.querySelector('[itemprop="name"] a span, [itemprop="name"]')?.innerText);
        
        let hotelUrl = card.querySelector('[itemprop="name"] a')?.getAttribute("href") || "";
        if (hotelUrl && !hotelUrl.startsWith("http")) {
          try { hotelUrl = new URL(hotelUrl, window.location.origin).href; } catch(e){}
        }

        const starRating = card.querySelector('[itemprop="starRating"] [itemprop="ratingValue"]')?.getAttribute("data-content") || "";
        const userRating = clean(card.querySelector('#hlistpg_hotel_user_rating [itemprop="ratingValue"]')?.innerText);
        const ratingLabel = clean(card.querySelector('.ratingText')?.innerText);
        const reviewCount = clean(card.querySelector('[itemprop="reviewCount"]')?.innerText);

        const addressText = clean(card.querySelector('[itemprop="address"]')?.innerText);
        const locationName = clean(card.querySelector('[itemprop="address"] .blueText')?.innerText || addressText);
        let distanceInfo = addressText.includes("|") ? clean(addressText.split("|").slice(1).join("|")) : "";

        const category = clean(card.querySelector('.pc__hotelCategoryPerNew')?.innerText);
        const origPrice = clean(card.querySelector('#hlistpg_hotel_cut_price')?.innerText);
        const offerPrice = clean(card.querySelector('#hlistpg_hotel_shown_price')?.innerText);

        const paragraphs = Array.from(card.querySelectorAll("p"));
        const taxes = clean(paragraphs.map(p => clean(p.innerText)).find(t => t.toLowerCase().includes("taxes & fees")) || "");
        const priceType = clean(paragraphs.map(p => clean(p.innerText)).find(t => t.toLowerCase() === "per night") || "Per Night");

        const photos = clean(card.querySelector('.imgHolder__footer__text')?.innerText);
        const description = clean(card.querySelector('#DontRemoveLLMContentBySEO_persuasions .pc__html')?.innerText);

        const inclusions = Array.from(card.querySelectorAll('.pc__inclusionPerNew, .pc__inclusionPerNew2'))
          .map(el => clean(el.innerText || el.textContent))
          .filter(Boolean)
          .filter((v, i, a) => a.indexOf(v) === i)
          .join(" | ");

        if (hotelName) {
          extractedCount++;
          const row = [
            searchLocation, checkIn, checkOut, hotelId, hotelName, hotelUrl,
            starRating, userRating, ratingLabel, reviewCount, locationName,
            distanceInfo, category, origPrice, offerPrice, taxes, priceType,
            inclusions, description, photos, window.location.href, new Date().toISOString()
          ];
          csv += row.map(escapeCsv).join(",") + "\n";
        }
      });

      const cleanFilename = `MMT_${searchLocation.replace(/[^a-zA-Z0-9-_ ]/g, "").replace(/\s+/g, "_")}_${Date.now()}.csv`;
      inPageDownload(csv, cleanFilename, "text/csv");
      return { count: extractedCount, filename: cleanFilename };
    }
  }, (results) => {
    if (results && results[0]?.result?.count > 0) {
      setStatus(`✅ Success! ${results[0].result.count} Hotels extracted aur download ho gaye.`);
    } else {
      setStatus("Scraping complete ho gayi. File check karein.", false);
    }
  });
}

// ============================================================
// CORE FEATURE 4: JOB PORTAL EXTRACTOR (Naukri, Unstop, Indeed)
// ============================================================
async function runJobExtractor() {
  const tab = await getActiveTabSafely();
  if (!tab) return;

  setStatus("Job listings extract ho rahi hain...");

  chrome.scripting.executeScript({
    target: { tabId: tab.id },
    function: () => {
      function inPageDownload(content, filename, mimeType) {
        const blob = new Blob([content], { type: `${mimeType};charset=utf-8;` });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.style.display = 'none';
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        setTimeout(() => {
          document.body.removeChild(a);
          URL.revokeObjectURL(url);
        }, 3000);
      }

      function clean(val) {
        return (val || "").replace(/\s+/g, ' ').trim();
      }

      function escapeCsv(val) {
        if (val === null || val === undefined) return '""';
        return `"${String(val).replace(/"/g, '""').replace(/\r?\n/g, ' ').trim()}"`;
      }

      const cards = document.querySelectorAll('.jobTuple, .srp-jobtuple-wrapper, .job-card, [class*="job-card"], [class*="jobTuple"], [class*="jobCard"]');
      if (cards.length === 0) {
        alert("Screen par job cards nahi mile! Kripya jobs page open karein aur thoda scroll karein.");
        return { count: 0 };
      }

      let csv = "Job Title,Company,Location,Experience/Salary,Job URL\n";
      let count = 0;

      cards.forEach(card => {
        const title = clean(card.querySelector('.title, [class*="title"], h2, h3, a')?.innerText || "N/A");
        const company = clean(card.querySelector('.company, [class*="company"], .comp-name')?.innerText || "N/A");
        const location = clean(card.querySelector('.loc, [class*="loc"], span[title*="Location"]')?.innerText || "N/A");
        const expSalary = clean(card.querySelector('.exp, [class*="exp"], .salary, [class*="salary"]')?.innerText || "N/A");
        const link = card.querySelector('a')?.href || window.location.href;

        if (title && title !== "N/A") {
          count++;
          csv += [title, company, location, expSalary, link].map(escapeCsv).join(",") + "\n";
        }
      });

      const fn = `Job_Portals_${Date.now()}.csv`;
      inPageDownload(csv, fn, 'text/csv');
      return { count };
    }
  }, (results) => {
    if (results && results[0]?.result?.count > 0) {
      setStatus(`✅ ${results[0].result.count} Jobs extract ho gaye!`);
    } else {
      setStatus("Job cards nahi mile.", true);
    }
  });
}

// ============================================================
// CORE FEATURE 5: SMART CLIPBOARD PARSER (Universal Fallback)
// 100% immune to anti-bot, Canvas, Shadow DOM, or obfuscation!
// ============================================================
async function runClipboardParser() {
  try {
    const rawText = await navigator.clipboard.readText();
    if (!rawText || rawText.trim() === "") {
      return alert("Pehle website par Ctrl+A aur Ctrl+C dabayein, phir is button ko click karein!");
    }

    const lines = rawText.split('\n').map(l => l.trim()).filter(l => l.length > 0);

    const blacklist = [
      "photos & videos", "login to book", "pay later", "onecircle", "earn", 
      "sponsored", "couple friendly", "breakfast included", "limited time sale", 
      "free cancellation", "per night", "view prices", "book now", "share", "save", "apply"
    ];

    let csvContent = "Title_or_Details,Primary_Price_or_Salary,Secondary_Price_or_Tax\n";
    let currentDetails = [];
    let currentPrices = [];

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lower = line.toLowerCase();

      // Junk Carousel & Icon filter
      const isCarouselGarbage = /^image\s*\d*$/i.test(lower) || /^\d+$/.test(lower);
      if (blacklist.some(b => lower.includes(b)) || isCarouselGarbage) continue;

      if (line.includes('₹') || line.includes('$') || lower.includes('lpa') || lower.includes('salary')) {
        if (!line.includes('-')) {
          currentPrices.push(line);
        }
      } else {
        if (currentPrices.length > 0) {
          let p1 = "N/A", p2 = "N/A";
          if (currentPrices.length === 1) p1 = currentPrices[0];
          else if (currentPrices.length >= 2) { p1 = currentPrices[0]; p2 = currentPrices[1]; }

          if (currentDetails.length > 0) {
            csvContent += `"${currentDetails.join(' | ').replace(/"/g, '""')}","${p1.replace(/"/g, '""')}","${p2.replace(/"/g, '""')}"\n`;
          }
          currentDetails = [];
          currentPrices = [];
        }
        currentDetails.push(line.replace(/"/g, '""'));
      }
    }

    if (currentDetails.length > 0 && currentPrices.length > 0) {
      let p1 = currentPrices[0] || "N/A";
      let p2 = currentPrices[1] || "N/A";
      csvContent += `"${currentDetails.join(' | ').replace(/"/g, '""')}","${p1.replace(/"/g, '""')}","${p2.replace(/"/g, '""')}"\n`;
    }

    downloadFile(csvContent, `Clipboard_Parsed_${Date.now()}.csv`, "text/csv");
    setStatus("✅ Clipboard text parsed & saved to CSV!");
  } catch (err) {
    alert("Clipboard read permission issue! Kripya page par click karke dubara try karein.");
  }
}

// ============================================================
// CORE FEATURE 6: EXTRACT ALL PAGE LINKS & URLS
// ============================================================
async function runDomLinks() {
  const tab = await getActiveTabSafely();
  if (!tab) return;

  chrome.scripting.executeScript({
    target: { tabId: tab.id },
    function: () => {
      const links = Array.from(document.querySelectorAll('a[href]')).map(a => {
        const text = (a.innerText || "").replace(/\s+/g, ' ').replace(/"/g, '""').trim();
        return `"${text}","${a.href}"`;
      });
      return "Link_Text,URL_Target\n" + links.join('\n');
    }
  }, (results) => {
    if (results && results[0]?.result) {
      downloadFile(results[0].result, `Page_Links_${Date.now()}.csv`, "text/csv");
      setStatus("✅ All page links successfully downloaded!");
    }
  });
}

// ============================================================
// CORE FEATURE 7: GOOGLE LIVE SEARCH TO RAG EXTRACTOR
// Runs inside the real Chrome browser session:
// - Zero Bot Blocks, Zero CAPTCHAs (Human authenticated session)
// - Extracts Organic Search Titles, Destination URLs & Snippets
// - Formats into Markdown briefing ready for ragdemo1/uploaded_docs
// ============================================================
async function runGoogleRagScrape() {
  const tab = await getActiveTabSafely();
  if (!tab) return;

  if (!tab.url || !tab.url.includes("google.com/search")) {
    setStatus("⚠️ Kripya pehle Google Search page open karein (e.g. google.com/search?q=...)!", true);
    return;
  }

  setStatus("🔍 Google Search results extract ho rahe hain...");

  chrome.scripting.executeScript({
    target: { tabId: tab.id },
    function: () => {
      const searchInput = document.querySelector('input[name="q"], textarea[name="q"]');
      const query = searchInput?.value || new URLSearchParams(window.location.search).get("q") || "Google_Search";
      
      const items = [];
      const resultBlocks = document.querySelectorAll('div.g, div[data-hveid]');
      const seenUrls = new Set();

      resultBlocks.forEach(block => {
        const h3 = block.querySelector('h3');
        const link = block.querySelector('a[href]');
        if (!h3 || !link) return;

        const href = link.href;
        if (!href.startsWith('http') || href.includes('google.com') || seenUrls.has(href)) return;
        seenUrls.add(href);

        const snippetEl = block.querySelector('div.VwiC3b, div[style*="-webkit-line-clamp"], span.aCOpRe');
        const snippet = snippetEl ? snippetEl.innerText.trim().replace(/\s+/g, ' ') : '';

        items.push({
          title: h3.innerText.trim(),
          url: href,
          snippet: snippet
        });
      });

      let md = `# 🌐 Google Live Intelligence Briefing: "${query}"\n\n`;
      md += `*Generated via AniScrape Browser Relay on: ${new Date().toLocaleString()}*\n`;
      md += `*Source Engine: Google Search (Real Authenticated Browser Session)*\n\n`;
      md += `## 📑 Summary of Discovered Intelligence (${items.length} Organic Sources)\n\n`;

      items.forEach((item, idx) => {
        md += `### ${idx + 1}. [${item.title}](${item.url})\n`;
        md += `- **URL**: ${item.url}\n`;
        if (item.snippet) {
          md += `- **Key Takeaway / Snippet**: ${item.snippet}\n`;
        }
        md += `\n---\n\n`;
      });

      return {
        query: query.replace(/[^a-zA-Z0-9_-]/g, '_').substring(0, 30),
        count: items.length,
        markdown: md
      };
    }
  }, (results) => {
    if (results && results[0]?.result) {
      const res = results[0].result;
      if (res.count === 0) {
        setStatus("⚠️ Koi organic search results nahi mile! Page refresh karke dobara try karein.", true);
        return;
      }
      const filename = `Google_Intel_${res.query}_${Date.now()}.md`;
      downloadFile(res.markdown, filename, "text/markdown");
      setStatus(`✅ ${res.count} Google results extracted! Saved ${filename} for RAG.`);
    } else {
      setStatus("Extraction fail hui. Check browser console.", true);
    }
  });
}

// ============================================================
// EVENT LISTENERS BINDING
// ============================================================
document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('googleRagScrape')?.addEventListener('click', runGoogleRagScrape);
  document.getElementById('universalAutoScrape')?.addEventListener('click', runUniversalSmartScrape);
  document.getElementById('launchFloatingDock')?.addEventListener('click', launchInPageDock);
  document.getElementById('mmtHotelScrape')?.addEventListener('click', runMmtHotelExtractor);
  document.getElementById('jobScrape')?.addEventListener('click', runJobExtractor);
  document.getElementById('clipboardScrape')?.addEventListener('click', runClipboardParser);
  document.getElementById('domScrape')?.addEventListener('click', runDomLinks);
});
