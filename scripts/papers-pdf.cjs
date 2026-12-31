// Render generated paper HTML files to PDF with Playwright Chromium.
// Usage: PLAYWRIGHT_MODULE=<path to playwright-core> node scripts/papers-pdf.cjs docs/papers/.pdf-manifest.json
const fs = require('fs');
const path = require('path');
const { pathToFileURL } = require('url');

const manifestPath = process.argv[2];
if (!manifestPath) {
  console.error('usage: node scripts/papers-pdf.cjs <manifest.json>');
  process.exit(2);
}
const playwrightPath = process.env.PLAYWRIGHT_MODULE;
if (!playwrightPath) {
  console.error('PLAYWRIGHT_MODULE is not set');
  process.exit(2);
}
const { chromium } = require(playwrightPath);

function esc(value) {
  return String(value).replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[ch]));
}

(async () => {
  const items = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const browser = await chromium.launch({ headless: true });
  let failed = 0;
  try {
    const page = await browser.newPage({ viewport: { width: 1240, height: 1754 } });
    for (const item of items) {
      const htmlAbs = path.resolve(item.html);
      const pdfAbs = path.resolve(item.pdf);
      try {
        await page.goto(pathToFileURL(htmlAbs).href, { waitUntil: 'load', timeout: 60000 });
        await page.emulateMedia({ media: 'print' });
        await page.pdf({
          path: pdfAbs,
          format: 'A4',
          printBackground: true,
          preferCSSPageSize: true,
          displayHeaderFooter: true,
          headerTemplate: '<span></span>',
          footerTemplate:
            '<div style="width:100%;padding:0 17mm;font:8px \'Segoe UI\',sans-serif;color:#666;display:flex;justify-content:space-between;">' +
            '<span>QAT · ' + esc(item.short) + ' · working paper</span>' +
            '<span>page <span class="pageNumber"></span> of <span class="totalPages"></span></span>' +
            '</div>',
          margin: { top: '17mm', bottom: '19mm', left: '17mm', right: '17mm' },
        });
        const size = fs.statSync(pdfAbs).size;
        console.log('pdf   ' + item.pdf + ' (' + size + ' bytes)');
        if (size < 2000) {
          console.error('ERROR: PDF suspiciously small: ' + item.pdf);
          failed += 1;
        }
      } catch (error) {
        console.error('ERROR: ' + item.pdf + ' :: ' + error.message);
        failed += 1;
      }
    }
  } finally {
    await browser.close();
  }
  process.exit(failed === 0 ? 0 : 1);
})();
