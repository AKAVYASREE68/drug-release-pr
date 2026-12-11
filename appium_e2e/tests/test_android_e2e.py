"""Android Appium E2E test suite."""

from __future__ import annotations

from dataclasses import dataclass
import time

from config import AppiumConfig, SCREENSHOTS_DIR
from driver_factory import create_android_driver
from pages.ids_ips_mobile_page import IdsIpsMobilePage


@dataclass
class MobileTestOutcome:
    name: str
    status: str  # PASSED | FAILED
    duration_sec: float
    screenshot_rel: str
    failure_reason: str = ""


def _wait_contains(fn, text: str, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if text in fn():
            return
        time.sleep(0.25)
    raise AssertionError(f"Expected '{text}' in '{fn()}'")


def test_mobile_dashboard_launch(page: IdsIpsMobilePage, cfg: AppiumConfig) -> None:
    page.open_target(cfg.target_web_url)
    assert "AI-Based Hybrid IDS/IPS" in page.text_of(page.HEADING)
    assert "%" in page.text_of(page.KPI_ACCURACY)


def test_mobile_ddos_preset_auto_block(page: IdsIpsMobilePage, cfg: AppiumConfig) -> None:
    page.open_target(cfg.target_web_url)
    page.select_preset("ddos_flood")
    page.analyze_flow()
    _wait_contains(lambda: page.text_of(page.VERDICT_LABEL), "DDoS")
    assert "BLOCK" in page.text_of(page.VERDICT_ACTION)


def test_mobile_encrypted_c2_detection(page: IdsIpsMobilePage, cfg: AppiumConfig) -> None:
    page.open_target(cfg.target_web_url)
    page.select_preset("encrypted_c2")
    page.analyze_flow()
    _wait_contains(lambda: page.text_of(page.VERDICT_LABEL), "EncryptedMalware")


def test_mobile_burst_simulation(page: IdsIpsMobilePage, cfg: AppiumConfig) -> None:
    page.open_target(cfg.target_web_url)
    before = int(page.text_of(page.KPI_FLOWS).split("/")[0].strip())
    page.simulate_burst()
    deadline = time.time() + 10.0
    while time.time() < deadline:
        after = int(page.text_of(page.KPI_FLOWS).split("/")[0].strip())
        if after >= before + 5:
            return
        time.sleep(0.25)
    raise AssertionError("Burst simulation did not increment mobile KPI flow counter")


def test_mobile_manual_ip_block(page: IdsIpsMobilePage, cfg: AppiumConfig) -> None:
    page.open_target(cfg.target_web_url)
    page.block_ip("198.51.100.88")
    _wait_contains(lambda: page.text_of(page.BLOCKLIST_BOX), "198.51.100.88")


MOBILE_TESTS = [
    test_mobile_dashboard_launch,
    test_mobile_ddos_preset_auto_block,
    test_mobile_encrypted_c2_detection,
    test_mobile_burst_simulation,
    test_mobile_manual_ip_block,
]


def execute_mobile_suite(cfg: AppiumConfig, logger: object) -> list[MobileTestOutcome]:
    outcomes: list[MobileTestOutcome] = []
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    driver = create_android_driver(cfg)
    try:
        page = IdsIpsMobilePage(driver, timeout=cfg.timeout_sec)
        for test_fn in MOBILE_TESTS:
            name = test_fn.__name__
            t0 = time.perf_counter()
            shot = SCREENSHOTS_DIR / f"{name}.png"
            try:
                logger.info("START %s on device=%s", name, cfg.device_name)
                test_fn(page, cfg)
                page.capture_screenshot(shot)
                dur = round(time.perf_counter() - t0, 2)
                logger.info("PASS  %s (%.2fs)", name, dur)
                outcomes.append(
                    MobileTestOutcome(
                        name=name,
                        status="PASSED",
                        duration_sec=dur,
                        screenshot_rel=f"screenshots/{name}.png",
                    )
                )
            except Exception as exc:
                dur = round(time.perf_counter() - t0, 2)
                try:
                    page.capture_screenshot(shot)
                except Exception:
                    pass
                logger.exception("FAIL  %s (%.2fs): %s", name, dur, exc)
                outcomes.append(
                    MobileTestOutcome(
                        name=name,
                        status="FAILED",
                        duration_sec=dur,
                        screenshot_rel=f"screenshots/{name}.png",
                        failure_reason=str(exc),
                    )
                )
    finally:
        driver.quit()
    return outcomes
