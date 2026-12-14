import { expect } from 'chai';
import SamlLogin from '../src/saml';
import { parseDomFromString } from '../src/xml';
import { signXmlResponse } from '../src/utility';
import { SignatureAlgorithm, SignatureTarget } from '../src/types';
import {
  ED25519_CERTIFICATE_PEM,
  EC_P256_CERTIFICATE_PEM,
  RSA_A_CERTIFICATE_PEM,
  RSA_A_PRIVATE_KEY_PKCS8_PEM,
  RSA_B_CERTIFICATE_PEM,
} from './saml-signing-fixtures';

const ISSUER = 'https://idp.example.com/characterization';
const APPLICATION_ENTITY_ID = 'https://app.example.com/saml/metadata';
const ACS_URL = 'https://app.example.com/saml/acs';
const REQUEST_ID = '_static-request-id';
const ORIGINAL_NAME_ID = 'original-user@example.com';
const TAMPERED_NAME_ID = 'attacker@example.com';

const unsignedResponseXml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_response1" Version="2.0" IssueInstant="2024-01-01T00:00:00.000Z" Destination="${ACS_URL}" InResponseTo="${REQUEST_ID}"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">${ISSUER}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assertion1" Version="2.0" IssueInstant="2024-01-01T00:00:00.000Z"><saml:Issuer>${ISSUER}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">${ORIGINAL_NAME_ID}</saml:NameID></saml:Subject><saml:Conditions><saml:AudienceRestriction><saml:Audience>${APPLICATION_ENTITY_ID}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>${ORIGINAL_NAME_ID}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>`;

const signResponse = (signatureAlgorithm: SignatureAlgorithm | undefined, signatureTarget: SignatureTarget = SignatureTarget.Response): string => {
  return signXmlResponse(unsignedResponseXml, {
    privateKey: RSA_A_PRIVATE_KEY_PKCS8_PEM,
    signatureAlgorithm,
    digestAlgorithm: signatureAlgorithm,
    signatureTarget,
  });
};

const toPostBody = (signedXml: string): string => `SAMLResponse=${encodeURIComponent(Buffer.from(signedXml).toString('base64'))}`;

const validate = (signedXml: string, providerCertificate: string | string[] | undefined | null) => {
  return new SamlLogin().validatePostResponse({
    providerCertificate: providerCertificate as string | string[],
    expectedProviderIssuer: ISSUER,
    applicationEntityId: APPLICATION_ENTITY_ID,
  }, toPostBody(signedXml));
};

const validateSignatureOnRoot = (signedXml: string, certs: string[]): boolean => {
  const document = parseDomFromString(signedXml);
  return new SamlLogin().validateSignature(signedXml, document.documentElement, certs);
};

const captureRejection = async (action: () => Promise<unknown>): Promise<{ code?: string; message: string; name: string }> => {
  try {
    await action();
  } catch (error) {
    const typed = error as { code?: string; message: string; name: string };
    return { code: typed.code, message: typed.message, name: typed.name };
  }
  throw new Error('Expected the operation to reject, but it resolved');
};

const getAlgorithmAttribute = (signedXml: string, elementName: string): string | undefined => {
  return signedXml.match(new RegExp(`<${elementName} Algorithm="([^"]+)"`))?.[1];
};

const algorithmCases: Array<{ shortName: SignatureAlgorithm; signatureMethodUri: string; digestMethodUri: string }> = [
  { shortName: 'sha1', signatureMethodUri: 'http://www.w3.org/2000/09/xmldsig#rsa-sha1', digestMethodUri: 'http://www.w3.org/2000/09/xmldsig#sha1' },
  { shortName: 'sha256', signatureMethodUri: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', digestMethodUri: 'http://www.w3.org/2001/04/xmlenc#sha256' },
  { shortName: 'sha512', signatureMethodUri: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512', digestMethodUri: 'http://www.w3.org/2001/04/xmlenc#sha512' },
];

describe('saml signature round trip characterization', function () {
  this.timeout(10000);

  algorithmCases.forEach(({ shortName, signatureMethodUri, digestMethodUri }) => {
    describe(`${shortName} signed response`, () => {
      it(`emits SignatureMethod ${signatureMethodUri}`, () => {
        expect(getAlgorithmAttribute(signResponse(shortName), 'SignatureMethod')).to.eql(signatureMethodUri);
      });

      it(`emits DigestMethod ${digestMethodUri}`, () => {
        expect(getAlgorithmAttribute(signResponse(shortName), 'DigestMethod')).to.eql(digestMethodUri);
      });

      it('validatePostResponse accepts it with the signing certificate and returns the asserted profile', async () => {
        const result = await validate(signResponse(shortName), RSA_A_CERTIFICATE_PEM);
        expect(result.loggedOut).to.eql(false);
        expect(result.profile?.nameID).to.eql(ORIGINAL_NAME_ID);
      });

      it('validatePostResponse accepts it when the signing certificate is one of several in an array', async () => {
        const result = await validate(signResponse(shortName), [RSA_B_CERTIFICATE_PEM, RSA_A_CERTIFICATE_PEM]);
        expect(result.profile?.nameID).to.eql(ORIGINAL_NAME_ID);
      });

      it('validateSignature returns true with the signing certificate', () => {
        expect(validateSignatureOnRoot(signResponse(shortName), [RSA_A_CERTIFICATE_PEM])).to.eql(true);
      });

      it('validateSignature returns false with a different RSA certificate', () => {
        expect(validateSignatureOnRoot(signResponse(shortName), [RSA_B_CERTIFICATE_PEM])).to.eql(false);
      });

      it('validatePostResponse rejects a different RSA certificate with InvalidSignature "Invalid signature"', async () => {
        const rejection = await captureRejection(() => validate(signResponse(shortName), RSA_B_CERTIFICATE_PEM));
        expect(rejection.code).to.eql('InvalidSignature');
        expect(rejection.message).to.eql('Invalid signature');
      });

      it('validatePostResponse rejects a tampered assertion with InvalidSignature "Invalid signature"', async () => {
        const tampered = signResponse(shortName).replace(`>${ORIGINAL_NAME_ID}</saml:NameID>`, `>${TAMPERED_NAME_ID}</saml:NameID>`);
        expect(tampered).to.include(TAMPERED_NAME_ID);
        const rejection = await captureRejection(() => validate(tampered, RSA_A_CERTIFICATE_PEM));
        expect(rejection.code).to.eql('InvalidSignature');
        expect(rejection.message).to.eql('Invalid signature');
      });
    });
  });

  describe('signatureAlgorithm and digestAlgorithm defaults', () => {
    it('undefined algorithms sign with rsa-sha256 and sha256', () => {
      const signedXml = signResponse(undefined);
      expect(getAlgorithmAttribute(signedXml, 'SignatureMethod')).to.eql('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256');
      expect(getAlgorithmAttribute(signedXml, 'DigestMethod')).to.eql('http://www.w3.org/2001/04/xmlenc#sha256');
    });

    it('a mismatched digest and signature pair (sha1 signature, sha512 digest) is emitted as given and still validates', async () => {
      const signedXml = signXmlResponse(unsignedResponseXml, {
        privateKey: RSA_A_PRIVATE_KEY_PKCS8_PEM,
        signatureAlgorithm: 'sha1',
        digestAlgorithm: 'sha512',
        signatureTarget: SignatureTarget.Response,
      });
      expect(getAlgorithmAttribute(signedXml, 'SignatureMethod')).to.eql('http://www.w3.org/2000/09/xmldsig#rsa-sha1');
      expect(getAlgorithmAttribute(signedXml, 'DigestMethod')).to.eql('http://www.w3.org/2001/04/xmlenc#sha512');
      const result = await validate(signedXml, RSA_A_CERTIFICATE_PEM);
      expect(result.profile?.nameID).to.eql(ORIGINAL_NAME_ID);
    });
  });

  describe('assertion level signature', () => {
    it('validatePostResponse accepts a response whose Assertion element is signed', async () => {
      const result = await validate(signResponse('sha256', SignatureTarget.Assertion), RSA_A_CERTIFICATE_PEM);
      expect(result.profile?.nameID).to.eql(ORIGINAL_NAME_ID);
    });

    it('validatePostResponse rejects a signed Assertion with a different RSA certificate as InvalidSignature', async () => {
      const rejection = await captureRejection(() => validate(signResponse('sha256', SignatureTarget.Assertion), RSA_B_CERTIFICATE_PEM));
      expect(rejection.code).to.eql('InvalidSignature');
      expect(rejection.message).to.eql('Invalid signature');
    });
  });

  describe('generateDelegationUrl', () => {
    const generateSignedResponse = async (signatureTarget?: SignatureTarget): Promise<string> => {
      const url = await new SamlLogin().generateDelegationUrl({
        issuerEntityId: ISSUER,
        privateKey: RSA_A_PRIVATE_KEY_PKCS8_PEM,
        applicationEntityId: APPLICATION_ENTITY_ID,
        applicationAssertionConsumerServiceUrl: ACS_URL,
        userId: ORIGINAL_NAME_ID,
        requestTimestamp: new Date('2024-01-01T00:00:00.000Z'),
        signatureTarget,
      });
      return Buffer.from(new URL(url).searchParams.get('SAMLResponse') as string, 'base64').toString('utf8');
    };

    it('always signs with rsa-sha256 because signatureAlgorithm is not an option on DelegationOptions', async () => {
      const signedXml = await generateSignedResponse();
      expect(getAlgorithmAttribute(signedXml, 'SignatureMethod')).to.eql('http://www.w3.org/2001/04/xmldsig-more#rsa-sha256');
    });

    it('always uses the sha256 DigestMethod', async () => {
      const signedXml = await generateSignedResponse();
      expect(getAlgorithmAttribute(signedXml, 'DigestMethod')).to.eql('http://www.w3.org/2001/04/xmlenc#sha256');
    });

    it('produces a Response signature that validateSignature accepts with the matching certificate', async () => {
      expect(validateSignatureOnRoot(await generateSignedResponse(), [RSA_A_CERTIFICATE_PEM])).to.eql(true);
    });

    it('produces a Response signature that validateSignature rejects with a different RSA certificate', async () => {
      expect(validateSignatureOnRoot(await generateSignedResponse(), [RSA_B_CERTIFICATE_PEM])).to.eql(false);
    });

    [SignatureTarget.Response, SignatureTarget.Assertion].forEach((signatureTarget) => {
      it(`with a ${signatureTarget} signature, validatePostResponse passes signature validation and then rejects the missing InResponseTo as InvalidResponse`, async () => {
        const rejection = await captureRejection(async () => validate(await generateSignedResponse(signatureTarget), RSA_A_CERTIFICATE_PEM));
        expect(rejection.code).to.eql('InvalidResponse');
        expect(rejection.message).to.eql('InResponseTo is not valid');
      });
    });
  });

  describe('verification with certificates whose key is not RSA', () => {
    it('[will change in phase 8b] validateSignature returns false for an EC P-256 certificate', () => {
      expect(validateSignatureOnRoot(signResponse('sha256'), [EC_P256_CERTIFICATE_PEM])).to.eql(false);
    });

    it('[will change in phase 8b] validatePostResponse rejects an EC P-256 certificate with InvalidSignature "Invalid signature"', async () => {
      const rejection = await captureRejection(() => validate(signResponse('sha256'), EC_P256_CERTIFICATE_PEM));
      expect(rejection.code).to.eql('InvalidSignature');
      expect(rejection.message).to.eql('Invalid signature');
    });

    it('[will change in phase 8b] an EC P-256 certificate does not mask the matching RSA certificate in the same array', async () => {
      const result = await validate(signResponse('sha256'), [EC_P256_CERTIFICATE_PEM, RSA_A_CERTIFICATE_PEM]);
      expect(result.profile?.nameID).to.eql(ORIGINAL_NAME_ID);
    });

    it('[will change in phase 8b] validateSignature throws "Unsupported crypto operation" for an Ed25519 certificate', () => {
      expect(() => validateSignatureOnRoot(signResponse('sha256'), [ED25519_CERTIFICATE_PEM]))
        .to.throw('Unsupported crypto operation')
        .with.property('code', 'ERR_CRYPTO_UNSUPPORTED_OPERATION');
    });

    it('[will change in phase 8b] validatePostResponse rejects an Ed25519 certificate with the raw ERR_CRYPTO_UNSUPPORTED_OPERATION error instead of InvalidSignature', async () => {
      const rejection = await captureRejection(() => validate(signResponse('sha256'), ED25519_CERTIFICATE_PEM));
      expect(rejection.code).to.eql('ERR_CRYPTO_UNSUPPORTED_OPERATION');
      expect(rejection.message).to.eql('Unsupported crypto operation');
    });

    it('[will change in phase 8b] an Ed25519 certificate ahead of the matching RSA certificate aborts verification with the raw error', async () => {
      const rejection = await captureRejection(() => validate(signResponse('sha256'), [ED25519_CERTIFICATE_PEM, RSA_A_CERTIFICATE_PEM]));
      expect(rejection.code).to.eql('ERR_CRYPTO_UNSUPPORTED_OPERATION');
    });

    it('[will change in phase 8b] an Ed25519 certificate after the matching RSA certificate is never reached and verification succeeds', async () => {
      const result = await validate(signResponse('sha256'), [RSA_A_CERTIFICATE_PEM, ED25519_CERTIFICATE_PEM]);
      expect(result.profile?.nameID).to.eql(ORIGINAL_NAME_ID);
    });
  });

  describe('verification with no usable certificate fails closed', () => {
    const missingCertificateCases: Array<{ label: string; providerCertificate: string | string[] | undefined | null }> = [
      { label: 'undefined', providerCertificate: undefined },
      { label: 'null', providerCertificate: null },
      { label: 'an empty string', providerCertificate: '' },
      { label: 'an empty array', providerCertificate: [] },
      { label: 'an array of only empty strings', providerCertificate: ['', ''] },
    ];

    missingCertificateCases.forEach(({ label, providerCertificate }) => {
      it(`validatePostResponse with ${label} rejects with InvalidSignature "Invalid signature"`, async () => {
        const rejection = await captureRejection(() => validate(signResponse('sha256'), providerCertificate));
        expect(rejection.code).to.eql('InvalidSignature');
        expect(rejection.message).to.eql('Invalid signature');
      });
    });

    it('validateSignature with an empty certificate list returns false', () => {
      expect(validateSignatureOnRoot(signResponse('sha256'), [])).to.eql(false);
    });

    it('an empty certificate in the array is skipped and the valid certificate after it still verifies', async () => {
      const result = await validate(signResponse('sha256'), ['', RSA_A_CERTIFICATE_PEM]);
      expect(result.profile?.nameID).to.eql(ORIGINAL_NAME_ID);
    });
  });

  describe('malformed certificate', () => {
    const malformedCases: Array<{ label: string; certificate: string; expectedCode: string; expectedMessage: string }> = [
      { label: 'PEM armor around non base64 text', certificate: '-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----', expectedCode: 'ERR_OSSL_UNSUPPORTED', expectedMessage: 'error:1E08010C:DECODER routines::unsupported' },
      { label: 'bare non base64 text without armor', certificate: 'not-a-certificate', expectedCode: 'ERR_OSSL_UNSUPPORTED', expectedMessage: 'error:1E08010C:DECODER routines::unsupported' },
      { label: 'bare base64 text that is not a DER certificate', certificate: 'AAAAAAAAAAAAAAAAAAAAAAAA', expectedCode: 'ERR_OSSL_ASN1_WRONG_TAG', expectedMessage: 'error:068000A8:asn1 encoding routines::wrong tag' },
    ];

    malformedCases.forEach(({ label, certificate, expectedCode, expectedMessage }) => {
      it(`[will change in phase 8b] validatePostResponse with ${label} leaks the raw OpenSSL error ${expectedCode} instead of InvalidCertificate`, async () => {
        const rejection = await captureRejection(() => validate(signResponse('sha256'), certificate));
        expect(rejection.code).to.eql(expectedCode);
        expect(rejection.message).to.eql(expectedMessage);
      });
    });
  });
});
