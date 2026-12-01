// Add/remove churn against the fraud-IP API (k6).
import http from 'k6/http';
import { check } from 'k6';

const API = __ENV.API || 'http://localhost:8080';

export const options = {
  scenarios: {
    churn: {
      executor: 'constant-arrival-rate',
      rate: Number(__ENV.K6_RATE || 50), timeUnit: '1s',
      duration: __ENV.K6_DURATION || '60s',
      preAllocatedVUs: 20, maxVUs: 100,
    },
  },
  thresholds: {
    'http_req_failed': ['rate<0.01'],
    'http_req_duration{op:add}': ['p(99)<100'],
    'http_req_duration{op:remove}': ['p(99)<100'],
    'checks': ['rate>0.99'],
  },
};

function randomIP() {
  const n = Math.floor(Math.random() * 65536); // 198.18.0.0/16 (verify.sh uses 198.19.x)
  return `198.18.${n >> 8}.${n & 255}`;
}

export default function () {
  const ip = randomIP();
  const add = http.post(`${API}/fraud-ips`, JSON.stringify({ ip, reason: 'k6 churn', source: 'k6', ttl_seconds: 300 }),
    { headers: { 'Content-Type': 'application/json' }, tags: { op: 'add' } });
  check(add, { 'added': (r) => r.status === 201 });
  const get = http.get(`${API}/fraud-ips/${ip}`, { tags: { op: 'get' } });
  check(get, { 'readable': (r) => r.status === 200 });
  // remove half of them so the stream carries tombstones too
  if (Math.random() < 0.5) {
    const del = http.del(`${API}/fraud-ips/${ip}`, null, { tags: { op: 'remove' } });
    check(del, { 'removed': (r) => r.status === 200 || r.status === 404 });
  }
}
