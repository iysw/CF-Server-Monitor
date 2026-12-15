import assert from 'node:assert/strict';
import test from 'node:test';
import worker from '../src/index.js';
import { clearAllCaches } from '../src/utils/cache.js';
import { clearSiteSettingsCache } from '../src/utils/settings.js';

const ALLOWED_ORIGIN = 'https://allowed.example';
const EVIL_ORIGIN = 'https://evil.example';
const VALID_TOKEN = 'good-token';

const SITE_OPTIONS = {
  is_public: 'true',
  turnstile_enabled: 'true',
  turnstile_site_key: 'site-key',
  turnstile_secret_key: 'secret-key',
  jwt_secret: 'j'.repeat(64)
};

// 只需让设置读取命中 site_options；服务器查询一律返回空，路由按 404 正常结束。
function createDb() {
  return {
    prepare(sql) {
      const statement = {
        bind() { return statement; },
        async first() {
          if (/key = 'site_options'/.test(sql)) {
            return { value: JSON.stringify(SITE_OPTIONS) };
          }
          return null;
        },
        async all() { return { results: [] }; },
        async run() { return { success: true }; }
      };
      return statement;
    }
  };
}

const env = {
  API_SECRET: 'test-secret-0123456789',
  CORS_ALLOWED_ORIGINS: ALLOWED_ORIGIN,
  DB: createDb()
};

async function withTurnstileStub(fn) {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    if (String(url).startsWith('https://challenges.cloudflare.com/')) {
      const body = JSON.parse(init.body);
      calls.push(body);
      return Response.json({ success: body.response === VALID_TOKEN });
    }
    throw new Error(`unexpected fetch: ${url}`);
  };
  try {
    return await fn(calls);
  } finally {
    globalThis.fetch = originalFetch;
  }
}

function requestServer(origin, token) {
  clearAllCaches();
  clearSiteSettingsCache();
  const headers = { Origin: origin };
  if (token) headers['X-Turnstile-Token'] = token;
  return worker.fetch(
    new Request('https://monitor.example/api/server?id=missing', { headers }),
    env,
    { waitUntil() {} }
  );
}

test('Turnstile 验证刚通过时，不在白名单的 Origin 不会被回显到 CORS 头', async () => {
  await withTurnstileStub(async (calls) => {
    const response = await requestServer(EVIL_ORIGIN, VALID_TOKEN);

    assert.equal(calls.length, 1, '应实际走到 Turnstile 校验');
    assert.notEqual(response.status, 403, 'Turnstile 应校验通过');
    assert.equal(response.headers.get('Access-Control-Allow-Origin'), null);
    assert.equal(response.headers.get('Access-Control-Allow-Credentials'), null);
  });
});

test('Turnstile 验证刚通过时，白名单 Origin 仍正常获得 CORS 头', async () => {
  await withTurnstileStub(async (calls) => {
    const response = await requestServer(ALLOWED_ORIGIN, VALID_TOKEN);

    assert.equal(calls.length, 1);
    assert.notEqual(response.status, 403);
    assert.equal(response.headers.get('Access-Control-Allow-Origin'), ALLOWED_ORIGIN);
    assert.equal(response.headers.get('Access-Control-Allow-Credentials'), 'true');
    assert.match(response.headers.get('Vary') || '', /Origin/);
  });
});

test('Turnstile token 无效时直接 403，且不回显 Origin', async () => {
  await withTurnstileStub(async () => {
    const response = await requestServer(EVIL_ORIGIN, 'bad-token');

    assert.equal(response.status, 403);
    assert.equal(response.headers.get('Access-Control-Allow-Origin'), null);
  });
});
