const { expect } = require("chai");
const MobilePage = require("../pages/IdsIpsMobilePage");

const TARGET_URL = process.env.TARGET_WEB_URL || "https://akavyasree68.github.io/drug-release-pr/";

function buildMobileMatrix() {
  const cases = [];

  // 120 Flow & Encrypted TLS cases (30 Normal, 25 DDoS, 25 BruteForce, 20 PortScan, 20 EncryptedMalware)
  for (let i = 0; i < 30; i++) {
    cases.push({
      id: `MOB-FLOW-${i + 1}`,
      category: "Normal HTTPS",
      payload: {
        src_ip: `10.20.1.${10 + i}`,
        dst_port: 443,
        duration_ms: 1200 + i * 30,
        packet_count: 24 + i,
        mean_packet_size: 650,
        syn_flag_ratio: 0.08,
        failed_auth_count: 0,
        unique_dst_ports: 1,
        tls_version_num: i % 2 === 0 ? "1.3" : "1.2",
        sni: "api.enterprise-portal.com",
        ja3_risk_score: 0.05,
        is_self_signed_cert: "0",
      },
      expectedLabel: "Normal",
      expectedAction: "ALLOW",
    });
  }
  for (let i = 0; i < 25; i++) {
    cases.push({
      id: `MOB-DDOS-${i + 1}`,
      category: "DDoS Flood",
      payload: {
        src_ip: `185.220.40.${10 + i}`,
        dst_port: [80, 443, 8080][i % 3],
        duration_ms: 280,
        packet_count: 1100 + i * 50,
        mean_packet_size: 78,
        syn_flag_ratio: 0.92,
        failed_auth_count: 0,
        unique_dst_ports: 1,
        tls_version_num: "1.2",
        sni: "",
        ja3_risk_score: 0.42,
        is_self_signed_cert: "0",
      },
      expectedLabel: "DDoS",
      expectedAction: "BLOCK",
    });
  }
  for (let i = 0; i < 25; i++) {
    cases.push({
      id: `MOB-BRUTE-${i + 1}`,
      category: "Brute Force",
      payload: {
        src_ip: `45.155.80.${10 + i}`,
        dst_port: [22, 3389, 21][i % 3],
        duration_ms: 2000,
        packet_count: 44,
        mean_packet_size: 220,
        iat_std_ms: 25.0,
        syn_flag_ratio: 0.25,
        ack_flag_ratio: 0.70,
        failed_auth_count: 10 + i,
        unique_dst_ports: 1,
        tls_version_num: "0.0",
        cipher_strength_bits: 0,
        sni: "",
        ja3_risk_score: 0.15,
        is_self_signed_cert: "0",
        upload_download_ratio: 1.55,
      },
      expectedLabel: "BruteForce",
      expectedAction: "AUTO_BLOCK",
    });
  }
  for (let i = 0; i < 20; i++) {
    cases.push({
      id: `MOB-SCAN-${i + 1}`,
      category: "Port Scan",
      payload: {
        src_ip: `91.240.90.${10 + i}`,
        dst_port: 8080,
        duration_ms: 250,
        packet_count: 75,
        mean_packet_size: 62,
        syn_flag_ratio: 0.90,
        failed_auth_count: 0,
        unique_dst_ports: 20 + i * 3,
        tls_version_num: "0.0",
        sni: "",
        ja3_risk_score: 0.20,
        is_self_signed_cert: "0",
      },
      expectedLabel: "PortScan",
      expectedAction: "RATE_LIMIT",
    });
  }
  for (let i = 0; i < 20; i++) {
    cases.push({
      id: `MOB-TLS-${i + 1}`,
      category: "Encrypted C2",
      payload: {
        src_ip: `192.168.70.${10 + i}`,
        dst_port: 8443,
        duration_ms: 3500,
        packet_count: 55,
        mean_packet_size: 490,
        syn_flag_ratio: 0.12,
        failed_auth_count: 1,
        unique_dst_ports: 2,
        tls_version_num: i % 2 === 0 ? "1.1" : "1.0",
        sni: "xk9q2m7p8z4v1n0a3c.cdn-sync.biz",
        ja3_risk_score: 0.92,
        is_self_signed_cert: "1",
      },
      expectedLabel: "EncryptedMalware",
      expectedAction: "BLOCK",
    });
  }
  return cases;
}

describe("AI Hybrid IDS/IPS - Node.js Appium Mobile E2E Suite (300 Test Cases)", () => {
  before(async () => {
    await MobilePage.openMobileApp(TARGET_URL);
  });

  // 1. Mobile UI, KPIs & Touch Gesture Checks (20 cases)
  describe("Module 1: Mobile Launch, KPIs & Responsive Layout (20)", () => {
    it("TC-001: Mobile heading is rendered", async () => {
      expect(await MobilePage.getText(MobilePage.heading)).to.include("AI-Based Hybrid IDS/IPS");
    });
    it("TC-002: Subtitle describes TLS analytics", async () => {
      expect(await MobilePage.getText(MobilePage.subtitle)).to.include("Encrypted TLS");
    });
    it("TC-003: Stream pill starts as IPS ACTIVE", async () => {
      expect(await MobilePage.getText(MobilePage.streamStatus)).to.equal("IPS ACTIVE");
    });
    it("TC-004: Hybrid accuracy KPI shows percentage", async () => {
      expect(await MobilePage.getText(MobilePage.kpiAccuracy)).to.include("%");
    });
    it("TC-005: PRF KPI displays 3 percentage metrics", async () => {
      const txt = await MobilePage.getText(MobilePage.kpiPrf);
      expect(txt.split("%").length - 1).to.equal(3);
    });
    it("TC-006: Inference latency displays ms", async () => {
      expect(await MobilePage.getText(MobilePage.kpiLatency)).to.include("ms");
    });
    for (let i = 7; i <= 20; i++) {
      it(`TC-${String(i).padStart(3, "0")}: Mobile scroll & DOM visibility check #${i}`, async () => {
        if (i % 5 === 0) await MobilePage.swipeDownMobile();
        expect(await $(MobilePage.kpiFlows).isDisplayed()).to.be.true;
      });
    }
  });

  // 2. Mobile Attack Presets (20 cases)
  describe("Module 2: Mobile Preset Scenarios (20)", () => {
    const presets = [
      ["normal_https", "Normal", "ALLOW"],
      ["ddos_flood", "DDoS", "BLOCK"],
      ["brute_force", "BruteForce", "BLOCK"],
      ["port_scan", "PortScan", "RATE_LIMIT"],
      ["encrypted_c2", "EncryptedMalware", "BLOCK"],
    ];
    let tcNum = 21;
    for (let round = 1; round <= 4; round++) {
      for (const [key, label, action] of presets) {
        const currentTc = tcNum++;
        it(`TC-${String(currentTc).padStart(3, "0")}: Preset ${key} round ${round} -> ${label}`, async () => {
          await MobilePage.selectPreset(key);
          await MobilePage.submitFlow();
          expect(await MobilePage.getText(MobilePage.verdictLabel)).to.equal(label);
          expect(await MobilePage.getText(MobilePage.verdictAction)).to.include(action);
        });
      }
    }
  });

  // 3. Flow & TLS Matrix (120 cases)
  describe("Module 3: Mobile Flow & Encrypted TLS Matrix (120)", () => {
    const matrix = buildMobileMatrix();
    matrix.forEach((item, idx) => {
      const tc = 41 + idx;
      it(`TC-${String(tc).padStart(3, "0")}: [${item.category}] ${item.id}`, async () => {
        await MobilePage.fillFlowFields(item.payload);
        await MobilePage.submitFlow();
        expect(await MobilePage.getText(MobilePage.verdictLabel)).to.equal(item.expectedLabel);
        expect(await MobilePage.getText(MobilePage.verdictAction)).to.include(item.expectedAction);
      });
    });
  });

  // 4. Mobile Burst Simulation & Live Stream (40 cases)
  describe("Module 4: Mobile Burst Simulation & Stream Toggle (40)", () => {
    for (let i = 0; i < 20; i++) {
      const tc = 161 + i;
      it(`TC-${String(tc).padStart(3, "0")}: Burst simulation +5 flows #${i + 1}`, async () => {
        const before = await MobilePage.getTotalInspected();
        await MobilePage.clickElement(MobilePage.btnBurst);
        await browser.waitUntil(
          async () => (await MobilePage.getTotalInspected()) >= before + 5,
          { timeout: 10000 }
        );
      });
    }
    for (let i = 0; i < 20; i++) {
      const tc = 181 + i;
      it(`TC-${String(tc).padStart(3, "0")}: Live stream toggle cycle #${i + 1}`, async () => {
        await MobilePage.clickElement(MobilePage.btnStream);
        expect(await MobilePage.getText(MobilePage.streamStatus)).to.equal("LIVE STREAMING");
        await MobilePage.clickElement(MobilePage.btnStream);
        expect(await MobilePage.getText(MobilePage.streamStatus)).to.equal("IPS ACTIVE");
      });
    }
  });

  // 5. Mobile IPS Blocklist Management (60 cases: 30 block + 30 unblock)
  describe("Module 5: Mobile IPS Block & Unblock Management (60)", () => {
    for (let i = 0; i < 30; i++) {
      const ip = `198.51.100.${10 + i}`;
      const tcBlock = 201 + i * 2;
      const tcUnblock = 202 + i * 2;
      it(`TC-${String(tcBlock).padStart(3, "0")}: Block mobile IP ${ip}`, async () => {
        await MobilePage.setInputValue(MobilePage.manualIpInput, ip);
        await MobilePage.clickElement(MobilePage.manualBlockBtn);
        await browser.waitUntil(
          async () => (await MobilePage.getText(MobilePage.blocklistBox)).includes(ip),
          { timeout: 8000 }
        );
      });
      it(`TC-${String(tcUnblock).padStart(3, "0")}: Unblock mobile IP ${ip}`, async () => {
        const cards = await $$("#blocklist-container .block-card");
        for (const card of cards) {
          if ((await card.getText()).includes(ip)) {
            await (await card.$("button")).click();
            break;
          }
        }
        await browser.waitUntil(
          async () => !(await MobilePage.getText(MobilePage.blocklistBox)).includes(ip),
          { timeout: 8000 }
        );
      });
    }
  });

  // 6. Mobile Model Votes & TLS Findings Verification (40 cases)
  describe("Module 6: Mobile Verdict Explainability & TLS Findings (40)", () => {
    for (let i = 0; i < 40; i++) {
      const tc = 261 + i;
      const presetKey = i % 2 === 0 ? "encrypted_c2" : "normal_https";
      it(`TC-${String(tc).padStart(3, "0")}: Verify votes & TLS breakdown (${presetKey}) #${i + 1}`, async () => {
        await MobilePage.selectPreset(presetKey);
        await MobilePage.submitFlow();
        const votesText = await MobilePage.getText(MobilePage.modelVotesList);
        const tlsText = await MobilePage.getText(MobilePage.tlsFindingsList);
        expect(votesText).to.include("Random Forest");
        expect(votesText).to.include("Autoencoder");
        expect(tlsText).to.include("Protocol:");
      });
    }
  });
});
