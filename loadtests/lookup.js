import http from "k6/http";
import { check } from "k6";
import { Trend, Rate } from "k6/metrics";

const TARGET_URL = __ENV.TARGET_URL || "http://127.0.0.1:8080/v1/hashes:lookup";
const ATTESTATION_TOKEN = __ENV.ATTESTATION_TOKEN || "";
const TARGET_RPS = Number(__ENV.TARGET_RPS || 1200);
const DURATION = __ENV.DURATION || "20s";

const lookupLatencyMs = new Trend("edge_lookup_duration_ms", true);
const lookupErrorRate = new Rate("edge_lookup_errors");

export const options = {
  scenarios: {
    constant_lookup_rate: {
      executor: "constant-arrival-rate",
      rate: TARGET_RPS,
      timeUnit: "1s",
      duration: DURATION,
      preAllocatedVUs: 64,
      maxVUs: 256,
    },
  },
  thresholds: {
    http_req_failed: ["rate<0.01"],
    http_req_duration: ["p(99)<40"],
    edge_lookup_errors: ["rate<0.01"],
  },
};

// Mix of realistic 4-byte SHA-256 hex prefixes (including seeded hit prefixes and cold misses)
const PREFIX_POOL = [
  "7c9e1a4b",
  "deadbeef",
  "01020304",
  "a94a8fe5",
  "9f86d081",
  "e3b0c442",
  "5e884898",
  "2c26b46b",
];

export default function () {
  const idx = (__VU * 131 + __ITER) % PREFIX_POOL.length;
  const p1 = PREFIX_POOL[idx];
  const p2 = PREFIX_POOL[(idx + 3) % PREFIX_POOL.length];

  const payload = JSON.stringify({ prefixes: [p1, p2] });
  const headers = {
    "Content-Type": "application/json",
  };
  if (ATTESTATION_TOKEN !== "") {
    headers["X-PhishGuard-Attestation"] = ATTESTATION_TOKEN;
  }

  const res = http.post(TARGET_URL, payload, { headers });
  lookupLatencyMs.add(res.timings.duration);

  const ok = check(res, {
    "status is 200": (r) => r.status === 200,
    "has Cache-TTL-Seconds header": (r) => r.headers["Cache-Ttl-Seconds"] !== undefined || r.headers["Cache-TTL-Seconds"] !== undefined,
  });
  lookupErrorRate.add(!ok);
}
