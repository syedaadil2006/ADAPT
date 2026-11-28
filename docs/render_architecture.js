// Renders ADAPT_Architecture.svg to a 3200x2000 PNG with headless Edge (needs: npm i puppeteer-core).
const path = require("path");
const { pathToFileURL } = require("url");
const puppeteer = require(process.env.PUPPETEER_CORE || "puppeteer-core");

(async () => {
  const browser = await puppeteer.launch({
    executablePath: "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", headless: true });
  const page = await browser.newPage();
  await page.setViewport({ width: 1600, height: 1000, deviceScaleFactor: 2 });
  await page.goto(pathToFileURL(path.join(__dirname, "ADAPT_Architecture.svg")).href);
  await page.screenshot({ path: path.join(__dirname, "ADAPT_Architecture.png") });
  await browser.close();
  console.log("wrote ADAPT_Architecture.png");
})();
