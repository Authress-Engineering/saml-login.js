import { expect } from 'chai';
import { execSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import SamlLogin from '../src/saml';
import { SignatureTarget } from '../src/types';

// Generates a self-signed keypair once for this suite, then uses the library's own
// generateDelegationUrl()/signXmlResponse() code path to build real, validly-signed SAML
// assertions with controllable NotBefore/NotOnOrAfter timestamps, mirroring the round-trip
// self-verification sketched out (commented) in generateDelegationUrl().
describe('assertion timestamp validity', () => {
  let privateKey: string;
  let publicCert: string;

  const applicationEntityId = 'http://localhost';
  const applicationAssertionConsumerServiceUrl = 'http://localhost/api/authentication/saml';
  const issuerEntityId = 'https://idp.example.com';

  before(() => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'saml-test-cert-'));
    const keyPath = path.join(dir, 'key.pem');
    const certPath = path.join(dir, 'cert.pem');
    execSync(`openssl req -x509 -newkey rsa:2048 -keyout ${keyPath} -out ${certPath} -days 1 -nodes -subj "/CN=test-saml-idp"`, { stdio: 'pipe' });
    privateKey = fs.readFileSync(keyPath, 'utf8');
    publicCert = fs.readFileSync(certPath, 'utf8');
    fs.rmSync(dir, { recursive: true, force: true });
  });

  // generateDelegationUrl() doesn't set InResponseTo on the top-level <Response> (it's meant for
  // IdP-initiated delegation). validatePostResponse() requires it, so with SignatureTarget.Assertion
  // only the <Assertion> subtree is signed, leaving the outer <Response> tag free to patch afterwards.
  async function generateSignedResponse(requestTimestamp: Date, inResponseTo: string) {
    const url = await new SamlLogin().generateDelegationUrl({
      issuerEntityId,
      privateKey,
      applicationEntityId,
      applicationAssertionConsumerServiceUrl,
      userId: 'user@example.com',
      requestTimestamp,
      signatureTarget: SignatureTarget.Assertion
    });

    const samlResponseBase64 = new URL(url).searchParams.get('SAMLResponse')!;
    const xml = Buffer.from(samlResponseBase64, 'base64').toString('utf8');
    const patchedXml = xml.replace('<samlp:Response ', `<samlp:Response InResponseTo="${inResponseTo}" `);

    const container = new URLSearchParams();
    container.set('SAMLResponse', Buffer.from(patchedXml).toString('base64'));
    return container.toString();
  }

  function validationOptions() {
    return {
      providerCertificate: publicCert,
      expectedProviderIssuer: issuerEntityId,
      applicationEntityId
    };
  }

  it('accepts a freshly issued assertion', async () => {
    const now = new Date();
    const samlEncodedBody = await generateSignedResponse(now, 'req-1');

    const result = await new SamlLogin().validatePostResponse(validationOptions(), samlEncodedBody);
    expect(result.profile?.nameID).to.eql('user@example.com');
  });

  it('rejects an assertion whose Conditions/SubjectConfirmationData are already expired', async () => {
    // generateDelegationUrl sets NotOnOrAfter to requestTimestamp + 30 minutes, so issuing it
    // 40 minutes in the past makes it already expired by the time it's validated "now".
    const issuedAt = new Date(Date.now() - 40 * 60 * 1000);
    const samlEncodedBody = await generateSignedResponse(issuedAt, 'req-2');

    try {
      await new SamlLogin().validatePostResponse(validationOptions(), samlEncodedBody);
      expect.fail('Expected an expired assertion to be rejected');
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    } catch (error: any) {
      expect(error.message).to.include('SAML assertion expired');
    }
  });

  it('rejects an assertion that is not yet valid', async () => {
    // Conditions/NotBefore is set to requestTimestamp - 5 minutes, so issuing it 10 minutes in
    // the future makes NotBefore still in the future relative to "now".
    const issuedAt = new Date(Date.now() + 10 * 60 * 1000);
    const samlEncodedBody = await generateSignedResponse(issuedAt, 'req-3');

    try {
      await new SamlLogin().validatePostResponse(validationOptions(), samlEncodedBody);
      expect.fail('Expected a not-yet-valid assertion to be rejected');
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    } catch (error: any) {
      expect(error.message).to.include('SAML assertion not yet valid');
    }
  });
});
