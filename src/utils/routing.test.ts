import test from 'node:test';
import assert from 'node:assert/strict';
import { buildPathForView, parseLocationToRoute } from './routing';

test('parseLocationToRoute resolves SPA paths and query parameters accurately', () => {
  assert.deepEqual(parseLocationToRoute('/', ''), { view: 'welcome' });
  assert.deepEqual(parseLocationToRoute('/catalog', ''), { view: 'catalog' });
  assert.deepEqual(parseLocationToRoute('/course/net-101-tcpip-recon/', ''), {
    view: 'course',
    courseId: 'net-101-tcpip-recon',
  });
  assert.deepEqual(parseLocationToRoute('/attack-defense', ''), {
    view: 'attack-defense',
  });
  assert.deepEqual(parseLocationToRoute('/range', ''), { view: 'range' });
  assert.deepEqual(parseLocationToRoute('/labs', ''), { view: 'labs' });
  assert.deepEqual(parseLocationToRoute('/paths', ''), { view: 'paths' });
  assert.deepEqual(parseLocationToRoute('/competitions', ''), {
    view: 'competitions',
  });
  assert.deepEqual(parseLocationToRoute('/assessments', ''), {
    view: 'assessments',
  });
  assert.deepEqual(parseLocationToRoute('/assessments/sec-301', ''), {
    view: 'assessments',
    courseId: 'sec-301',
  });
  assert.deepEqual(parseLocationToRoute('/profile', ''), { view: 'profile' });
  assert.deepEqual(parseLocationToRoute('/lms', ''), { view: 'profile' });

  const verifyRoute = parseLocationToRoute(
    '/assessments',
    '?verify=RLA-2026-SEC101-ABCD&sig=SIG-SHA256-1234'
  );
  assert.deepEqual(verifyRoute, { view: 'assessments' });

  const pairRoute = parseLocationToRoute(
    '/',
    '?pair=SES-1234&token=TOK-ABCD'
  );
  assert.deepEqual(pairRoute, { view: 'pair' });

  assert.deepEqual(parseLocationToRoute('/unknown-route', ''), {
    view: 'welcome',
  });
});

test('buildPathForView emits canonical SPA paths', () => {
  assert.equal(buildPathForView('welcome'), '/');
  assert.equal(buildPathForView('catalog'), '/catalog');
  assert.equal(buildPathForView('course', 'net-101'), '/course/net-101');
  assert.equal(buildPathForView('attack-defense'), '/attack-defense');
  assert.equal(buildPathForView('range'), '/range');
  assert.equal(buildPathForView('profile'), '/profile');
});
