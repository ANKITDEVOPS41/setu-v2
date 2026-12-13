import { test, expect } from '@playwright/test';

test('virtual authenticator registers and approves the exact synthetic intent', async ({ page, context }) => {
  await page.goto('/');
  await expect(page.getByRole('button', { name: /Financial eligibility pre-check/ })).toBeVisible();
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true,
  } });
  await page.getByRole('button', { name: 'Register device passkey' }).click();
  await expect(page.getByText('Passkey registered for this local sandbox.')).toBeVisible();
  await page.getByRole('button', { name: /Review request/ }).click();
  await expect(page.getByText('Who is asking')).toBeVisible();
  await page.getByRole('button', { name: /Approve and verify/ }).click();
  await expect(page.getByText('PRESENTATION VERIFIED')).toBeVisible();
  await expect(page.getByText('Device user verification (WebAuthn)')).toBeVisible();
});
