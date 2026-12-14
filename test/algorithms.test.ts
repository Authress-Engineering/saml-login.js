import { expect } from 'chai';
import * as crypto from 'crypto';
import { getDigestAlgorithm, getSigner, getSigningAlgorithm } from '../src/algorithms';
import { RSA_A_CERTIFICATE_PEM, RSA_A_PRIVATE_KEY_PKCS8_PEM } from './saml-signing-fixtures';

const RSA_SHA1_URI = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
const RSA_SHA256_URI = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
const RSA_SHA512_URI = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512';
const SHA1_DIGEST_URI = 'http://www.w3.org/2000/09/xmldsig#sha1';
const SHA256_DIGEST_URI = 'http://www.w3.org/2001/04/xmlenc#sha256';
const SHA512_DIGEST_URI = 'http://www.w3.org/2001/04/xmlenc#sha512';

const shortNameCases: Array<{ label: string; shortName: string | undefined; signingUri: string; digestUri: string; verifierName: string }> = [
  { label: 'sha1 selects the RSA-SHA1 case', shortName: 'sha1', signingUri: RSA_SHA1_URI, digestUri: SHA1_DIGEST_URI, verifierName: 'RSA-SHA1' },
  { label: 'sha256 selects the explicit RSA-SHA256 case', shortName: 'sha256', signingUri: RSA_SHA256_URI, digestUri: SHA256_DIGEST_URI, verifierName: 'RSA-SHA256' },
  { label: 'sha512 selects the RSA-SHA512 case', shortName: 'sha512', signingUri: RSA_SHA512_URI, digestUri: SHA512_DIGEST_URI, verifierName: 'RSA-SHA512' },
  { label: 'undefined falls through to the sha256 default', shortName: undefined, signingUri: RSA_SHA256_URI, digestUri: SHA256_DIGEST_URI, verifierName: 'RSA-SHA256' },
  { label: 'an unknown value falls through to the sha256 default', shortName: 'md5', signingUri: RSA_SHA256_URI, digestUri: SHA256_DIGEST_URI, verifierName: 'RSA-SHA256' },
  { label: 'an upper case name is unknown and falls through to the sha256 default', shortName: 'SHA512', signingUri: RSA_SHA256_URI, digestUri: SHA256_DIGEST_URI, verifierName: 'RSA-SHA256' },
  { label: 'an empty string is unknown and falls through to the sha256 default', shortName: '', signingUri: RSA_SHA256_URI, digestUri: SHA256_DIGEST_URI, verifierName: 'RSA-SHA256' },
];

describe('algorithms.ts characterization', function () {
  this.timeout(10000);

  describe('getSigningAlgorithm()', () => {
    shortNameCases.forEach(({ label, shortName, signingUri }) => {
      it(`${label}: returns ${signingUri}`, () => {
        expect(getSigningAlgorithm(shortName)).to.eql(signingUri);
      });
    });
  });

  describe('getDigestAlgorithm()', () => {
    shortNameCases.forEach(({ label, shortName, digestUri }) => {
      it(`${label}: returns ${digestUri}`, () => {
        expect(getDigestAlgorithm(shortName)).to.eql(digestUri);
      });
    });
  });

  describe('getSigner()', () => {
    const payload = Buffer.from('static-characterization-payload');

    shortNameCases.forEach(({ label, shortName, verifierName }) => {
      it(`${label}: produces a signature that verifies with ${verifierName} and the RSA certificate`, () => {
        const signer = getSigner(shortName);
        signer.update(payload);
        const signature = signer.sign(RSA_A_PRIVATE_KEY_PKCS8_PEM);

        const verifier = crypto.createVerify(verifierName);
        verifier.update(payload);
        expect(verifier.verify(RSA_A_CERTIFICATE_PEM, signature)).to.eql(true);
      });
    });

    it('sha1 signer output is rejected by an RSA-SHA256 verifier', () => {
      const signer = getSigner('sha1');
      signer.update(payload);
      const signature = signer.sign(RSA_A_PRIVATE_KEY_PKCS8_PEM);

      const verifier = crypto.createVerify('RSA-SHA256');
      verifier.update(payload);
      expect(verifier.verify(RSA_A_CERTIFICATE_PEM, signature)).to.eql(false);
    });

    it('[will change in phase 8b] an unknown value still produces an RSA-SHA256 signer instead of throwing', () => {
      expect(() => getSigner('ml-dsa-65')).to.not.throw();
    });
  });
});
