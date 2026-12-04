import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the local benchmark and KEM payload identify what they count', async ({ page }) => {
  // Retire the unrelated demonstration fixture before the startup code can
  // use it. Abort if the production bundle no longer has the expected seam.
  await page.route('**/assets/index-*.js', async route => {
    const response = await route.fetch();
    const script = await response.text();
    const fixture = /(\.interceptedRecord=)await [\w$]+\([\w$]+\[0\]\)(?=,[\w$]+\.currentStep=1)/g;
    if ((script.match(fixture) ?? []).length !== 1) {
      await route.abort();
      throw new Error('Could not isolate the benchmark from the fixture');
    }
    await route.fulfill({ response, body: script.replace(fixture, '$1null') });
  });
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await page.locator('#tab-wires').click();
  const wires = page.locator('#tab-panel-wires');
  const payload = wires.locator('.metric-card', { hasText: 'Added ML-KEM payload' });
  await expect(payload).toContainText('+2,272 bytes');
  await expect(payload).toContainText('before protocol framing');
  const benchmark = wires.locator('section.benchmark-card');
  await expect(benchmark).toContainText('Local browser benchmark');
  await expect(benchmark).toContainText('50 rounds per path');
  await expect(benchmark).toContainText('no separate warm-up');
  await expect(benchmark).toContainText('network and TLS handshake processing are outside this measurement');

  await benchmark.getByRole('button', { name: 'Run benchmark' }).click();
  const rates = benchmark.locator('.cards-grid strong');
  await expect(rates).toHaveCount(3);
  for (const rate of await rates.allTextContents()) expect(Number(rate)).toBeGreaterThan(0);
  await expect(benchmark).toContainText('Elapsed time change vs X25519');
  const { violations } = await new AxeBuilder({ page }).include('section.benchmark-card')
    .include('#tab-panel-wires .metric-card').withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
  await page.evaluate(() => {
    crypto.subtle.generateKey = async () => { throw new Error('Classroom interruption'); };
  });
  await benchmark.getByRole('button', { name: 'Run benchmark' }).click();
  await expect(wires).toContainText('No benchmark results yet');
  await expect(rates).toHaveCount(0);
  await page.getByRole('tab', { name: 'Live handshake' }).click();
  for (let step = 1; step < 6; step += 1) {
    await page.locator('#next-step').click();
  }
  const outcome = page.locator('.metrics-row');
  await expect(outcome).toContainText('Local computation time');
  await expect(outcome).toContainText('Added ML-KEM payload');
  await expect(outcome).toContainText('+2,272 bytes');
});
