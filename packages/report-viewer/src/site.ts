// Links into the published PCAF site, where every test case has a page at the path of its FCAF markdown file.
import { issuerTestCasePath, testCasePath } from '@eudi-pcaf/fcaf-render';

export const PCAF_SITE = 'https://eudi-pcaf.eudi-wallet.dev/pcaf/';

/** The page of a test case on the PCAF site, or `undefined` for an id without a page (unknown prefix or layout). */
export function testCaseUrl(id: string, site = PCAF_SITE): string | undefined {
  try {
    const path = id.startsWith('RP_') ? testCasePath(id) : id.startsWith('PP_') || id.startsWith('AP_') ? issuerTestCasePath(id) : undefined;
    return path === undefined ? undefined : `${site}${path.replace(/\.md$/, '/')}`;
  } catch {
    return undefined;
  }
}
