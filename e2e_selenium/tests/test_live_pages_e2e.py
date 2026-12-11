"""Live GitHub Pages Selenium E2E test suite using Page Object Model."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import time
from typing import Callable

from config import E2EConfig, PROJECT_ROOT, SCREENSHOTS_DIR
from driver_factory import create_driver
from pages.dashboard_page import DashboardPage


@dataclass
class TestOutcome:
    name: str
    status: str  # PASSED | FAILED | SKIPPED
    duration_sec: float
    screenshot_rel: str
    failure_reason: str = ""


def _wait_for_text_change(fn: Callable[[], str], expected_substr: str, timeout: float = 8.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if expected_substr in fn():
            return
        time.sleep(0.2)
    raise AssertionError(f"Timed out waiting for '{expected_substr}', got '{fn()}'")


def test_page_loads_and_kpis_visible(page: DashboardPage) -> None:
    page.load_dashboard()
    assert "AI-Based Hybrid IDS/IPS" in page.text_of(page.HEADING)
    assert "%" in page.text_of(page.KPI_ACCURACY)
    assert "%" in page.text_of(page.KPI_PRF)
    assert "ms" in page.text_of(page.KPI_LATENCY)


def test_charts_and_benchmark_table_rendered(page: DashboardPage) -> None:
    page.load_dashboard()
    w1, h1 = page.get_canvas_size(page.CHART_MODELS)
    w2, h2 = page.get_canvas_size(page.CHART_FEATURES)
    assert w1 > 100 and h1 > 100, f"Model chart invalid size: {w1}x{h1}"
    assert w2 > 100 and h2 > 100, f"Feature chart invalid size: {w2}x{h2}"
    rows = page.driver.find_elements(*page.MODEL_TABLE_ROWS)
    assert len(rows) >= 5, f"Expected >=5 model rows, found {len(rows)}"


def test_analyze_normal_https_preset(page: DashboardPage) -> None:
    page.load_dashboard()
    page.select_preset("normal_https")
    page.submit_flow_analysis()
    _wait_for_text_change(lambda: page.text_of(page.VERDICT_LABEL), "Normal")
    assert "ALLOW" in page.text_of(page.VERDICT_ACTION)


def test_analyze_ddos_flood_auto_blocks(page: DashboardPage) -> None:
    page.load_dashboard()
    page.select_preset("ddos_flood")
    page.submit_flow_analysis()
    _wait_for_text_change(lambda: page.text_of(page.VERDICT_LABEL), "DDoS")
    assert "BLOCK" in page.text_of(page.VERDICT_ACTION)
    assert "185.220.101.47" in page.text_of(page.BLOCKLIST_CONTAINER)


def test_analyze_encrypted_c2_tls_metadata(page: DashboardPage) -> None:
    page.load_dashboard()
    page.select_preset("encrypted_c2")
    page.submit_flow_analysis()
    _wait_for_text_change(lambda: page.text_of(page.VERDICT_LABEL), "EncryptedMalware")
    tls_text = page.text_of(page.TLS_FINDINGS)
    assert "TLS" in tls_text and "SNI" in tls_text


def test_simulate_burst_updates_feed_and_counters(page: DashboardPage) -> None:
    page.load_dashboard()
    before = page.get_total_inspected_count()
    page.trigger_burst_simulation()
    deadline = time.time() + 8.0
    while time.time() < deadline:
        if page.get_total_inspected_count() >= before + 5:
            break
        time.sleep(0.2)
    after = page.get_total_inspected_count()
    assert after >= before + 5, f"Expected inspected count >= {before + 5}, got {after}"


def test_manual_ip_block_and_unblock(page: DashboardPage) -> None:
    page.load_dashboard()
    test_ip = "203.0.113.99"
    page.block_ip(test_ip)
    _wait_for_text_change(lambda: page.text_of(page.BLOCKLIST_CONTAINER), test_ip)
    page.unblock_ip(test_ip)
    deadline = time.time() + 6.0
    while time.time() < deadline:
        if test_ip not in page.text_of(page.BLOCKLIST_CONTAINER):
            return
        time.sleep(0.2)
    raise AssertionError(f"IP {test_ip} remained in blocklist after unblock")


def test_csv_batch_upload_and_summary(page: DashboardPage) -> None:
    page.load_dashboard()
    sample_csv = PROJECT_ROOT / "data" / "sample_traffic.csv"
    assert sample_csv.exists(), f"Missing sample CSV at {sample_csv}"
    page.upload_csv(sample_csv)
    summary_text = page.text_of(page.CSV_SUMMARY)
    assert "Rows: 60" in summary_text, f"Unexpected CSV summary: {summary_text}"
    rows = page.driver.find_elements(*page.CSV_TABLE_ROWS)
    assert len(rows) > 0, "Expected populated CSV batch table rows"


ALL_TESTS = [
    test_page_loads_and_kpis_visible,
    test_charts_and_benchmark_table_rendered,
    test_analyze_normal_https_preset,
    test_analyze_ddos_flood_auto_blocks,
    test_analyze_encrypted_c2_tls_metadata,
    test_simulate_burst_updates_feed_and_counters,
    test_manual_ip_block_and_unblock,
    test_csv_batch_upload_and_summary,
]


def execute_e2e_suite(cfg: E2EConfig, logger: object) -> list[TestOutcome]:
    """Execute all live E2E tests against cfg.base_url and capture screenshots."""
    outcomes: list[TestOutcome] = []
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    driver = create_driver(cfg)
    try:
        page = DashboardPage(driver, cfg.base_url, timeout=cfg.timeout_sec)
        for test_fn in ALL_TESTS:
            name = test_fn.__name__
            t0 = time.perf_counter()
            shot_file = SCREENSHOTS_DIR / f"{name}.png"
            try:
                logger.info("START %s against %s", name, cfg.base_url)
                test_fn(page)
                page.screenshot(shot_file)
                dur = round(time.perf_counter() - t0, 2)
                logger.info("PASS  %s (%.2fs)", name, dur)
                outcomes.append(
                    TestOutcome(
                        name=name,
                        status="PASSED",
                        duration_sec=dur,
                        screenshot_rel=f"../Screenshots/{name}.png",
                    )
                )
            except Exception as exc:
                dur = round(time.perf_counter() - t0, 2)
                try:
                    page.screenshot(shot_file)
                except Exception:
                    pass
                logger.exception("FAIL  %s (%.2fs): %s", name, dur, exc)
                outcomes.append(
                    TestOutcome(
                        name=name,
                        status="FAILED",
                        duration_sec=dur,
                        screenshot_rel=f"../Screenshots/{name}.png",
                        failure_reason=str(exc),
                    )
                )
    finally:
        driver.quit()
    return outcomes
