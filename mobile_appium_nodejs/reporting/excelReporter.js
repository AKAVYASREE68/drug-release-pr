const path = require("path");
const fs = require("fs");
const ExcelJS = require("exceljs");

async function generateMobileExcelReport(results, outputPath) {
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  const wb = new ExcelJS.Workbook();
  wb.creator = "Node.js Appium Mobile E2E Framework";
  wb.created = new Date();

  const total = results.length;
  const passed = results.filter((r) => r.status === "PASSED").length;
  const failed = total - passed;
  const passRate = total ? ((passed / total) * 100).toFixed(2) : "0.00";

  const summarySheet = wb.addWorksheet("Executive Summary");
  summarySheet.columns = [
    { header: "Metric", key: "metric", width: 32 },
    { header: "Value", key: "value", width: 36 },
  ];
  summarySheet.addRows([
    { metric: "Platform", value: "Android (Appium UiAutomator2 + Node.js)" },
    { metric: "Executed At", value: new Date().toISOString() },
    { metric: "Total Mobile Test Cases", value: total },
    { metric: "Passed", value: passed },
    { metric: "Failed", value: failed },
    { metric: "Pass Rate", value: `${passRate}%` },
  ]);

  const moduleSheet = wb.addWorksheet("Module Analysis");
  moduleSheet.columns = [
    { header: "Module / Suite", key: "suite", width: 46 },
    { header: "Total", key: "total", width: 12 },
    { header: "Passed", key: "passed", width: 12 },
    { header: "Failed", key: "failed", width: 12 },
    { header: "Pass Rate", key: "rate", width: 14 },
  ];
  const bySuite = {};
  for (const r of results) {
    if (!bySuite[r.suite]) bySuite[r.suite] = [];
    bySuite[r.suite].push(r);
  }
  for (const [suite, items] of Object.entries(bySuite)) {
    const p = items.filter((x) => x.status === "PASSED").length;
    moduleSheet.addRow({
      suite,
      total: items.length,
      passed: p,
      failed: items.length - p,
      rate: `${((p / items.length) * 100).toFixed(2)}%`,
    });
  }

  const casesSheet = wb.addWorksheet("All Test Cases");
  casesSheet.columns = [
    { header: "#", key: "num", width: 8 },
    { header: "Suite", key: "suite", width: 42 },
    { header: "Test Case", key: "title", width: 52 },
    { header: "Status", key: "status", width: 12 },
    { header: "Duration (ms)", key: "durationMs", width: 15 },
    { header: "Error", key: "error", width: 40 },
  ];
  results.forEach((r, idx) => {
    casesSheet.addRow({ num: idx + 1, ...r });
  });

  await wb.xlsx.writeFile(outputPath);
  return outputPath;
}

module.exports = { generateMobileExcelReport };
