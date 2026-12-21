'use strict';
// hunt-3 J1-07: GET …/snapshot and …/backing replay pending producer work under the channel lock
// before answering, so they need the bearer token like a write. Express routers are non-strict
// and case-insensitive: every spelling that reaches those handlers must be refused without it.
const test = require('node:test'), assert = require('node:assert/strict');
const http = require('node:http');
process.env.INTMAX_API_TOKEN = 'test-token';
delete process.env.INTMAX_DEV;
delete process.env.INTMAX_AUTH_READS;
const { auth } = require('../../api/lib/security');
// express is a dependency of api/, not of node/: the routing half runs where it is installed.
let express = null;
try { express = require('../../api/node_modules/express'); } catch (e) { /* not installed here */ }

const SPELLINGS = (name) => [name, name + '/', name.toUpperCase(), name[0].toUpperCase() + name.slice(1) + '/'];

test('the auth middleware asks for the token on every spelling of snapshot/backing', () => {
  const run = (path, authorization) => {
    let status = 200, passed = false;
    auth({ method: 'GET', path, headers: authorization ? { authorization } : {} },
      { status(n) { status = n; return this; }, json() {} }, () => { passed = true; });
    return { status, passed };
  };
  for (const name of ['snapshot', 'backing', 'registration-record', 'deposit/info']) {
    for (const spelling of SPELLINGS(name)) {
      const path = `/channel/7/${spelling}`;
      assert.deepEqual(run(path), { status: 401, passed: false }, path);
      assert.deepEqual(run(path, 'Bearer test-token'), { status: 200, passed: true }, path);
    }
  }
  assert.deepEqual(run('/channel/7/tokens'), { status: 200, passed: true }, 'an ordinary read stays open');
  assert.deepEqual(run('/channel/7/snapshot/x'), { status: 200, passed: true }, 'not one of the two routes');
});

async function serve(t) {
  const app = express();
  app.use('/api/v1', auth);
  const router = express.Router({ mergeParams: true });
  for (const name of ['snapshot', 'backing', 'tokens']) router.get('/' + name, (req, res) => res.json({ reached: name }));
  app.use('/api/v1/channel/:ch', router);
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const get = async (path, token) => {
    const r = await fetch(`http://127.0.0.1:${server.address().port}${path}`, token ? { headers: { authorization: `Bearer ${token}` } } : {});
    return { status: r.status, body: await r.json() };
  };
  return get;
}

test('every spelling of the snapshot/backing routes needs the token', { skip: !express && 'api/node_modules/express is not installed' }, async (t) => {
  const get = await serve(t);
  for (const name of ['snapshot', 'backing']) {
    for (const spelling of SPELLINGS(name)) {
      const path = `/api/v1/channel/7/${spelling}`;
      assert.equal((await get(path)).status, 401, path);
      const authed = await get(path, 'test-token');
      assert.deepEqual([authed.status, authed.body.reached], [200, name], path + ' reaches the handler');
    }
  }
  // An ordinary read stays open.
  assert.deepEqual((await get('/api/v1/channel/7/tokens')).body, { reached: 'tokens' });
});
