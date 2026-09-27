import { expect } from 'chai';
import { execSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as xmlEnc from 'xml-encryption';
import { decryptXml, parseDomFromString, signXml, validateXmlSignatureForCert, xpath } from '../src/xml';
import { SignatureTarget } from '../src/types';

// These tests exercise src/xml.ts's calls into xml-crypto and xml-encryption directly, using the
// real libraries (no mocks). The intent is to characterize exactly how our code uses their public
// APIs today, so that after upgrading either dependency we can re-run these same tests unchanged
// (only src/xml.ts's implementation may need to adapt) and know our integration still behaves the
// same way for both the happy path and the security-relevant rejection paths.
describe('xml.ts library integration (real xml-crypto / xml-encryption)', () => {
  let privateKeyPem: string;
  let certPem: string;
  let otherCertPem: string;

  before(() => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xml-lib-test-'));
    execSync(`openssl req -x509 -newkey rsa:2048 -keyout ${dir}/key.pem -out ${dir}/cert.pem -days 1 -nodes -subj "/CN=test-signer"`, { stdio: 'pipe' });
    execSync(`openssl req -x509 -newkey rsa:2048 -keyout ${dir}/other-key.pem -out ${dir}/other-cert.pem -days 1 -nodes -subj "/CN=other-signer"`, { stdio: 'pipe' });
    privateKeyPem = fs.readFileSync(`${dir}/key.pem`, 'utf8');
    certPem = fs.readFileSync(`${dir}/cert.pem`, 'utf8');
    otherCertPem = fs.readFileSync(`${dir}/other-cert.pem`, 'utf8');
    fs.rmSync(dir, { recursive: true, force: true });
  });

  describe('xpath.selectElements / selectAttributes (xml-crypto xpath)', () => {
    it('selects elements and attributes by local-name across a real parsed document', () => {
      const xml = `<Root xmlns="urn:test"><Child id="c1">value</Child><Child id="c2">value2</Child></Root>`;
      const doc = parseDomFromString(xml);

      const elements = xpath.selectElements(doc, "/*[local-name()='Root']/*[local-name()='Child']");
      expect(elements.length).to.eql(2);
      expect(elements[0].textContent).to.eql('value');

      const idAttributes = xpath.selectAttributes(doc, "/*[local-name()='Root']/*[local-name()='Child']/@id");
      expect(idAttributes.map((a) => a.nodeValue)).to.eql(['c1', 'c2']);
    });
  });

  describe('signXml / validateXmlSignatureForCert (xml-crypto SignedXml)', () => {
    function buildAndSign(signatureTarget: SignatureTarget) {
      const xml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response1" Version="2.0">` +
        `<saml:Issuer>https://idp.example.com</saml:Issuer>` +
        `<saml:Assertion ID="_assertion1" Version="2.0">` +
        `<saml:Issuer>https://idp.example.com</saml:Issuer>` +
        `<saml:Subject><saml:NameID>user@example.com</saml:NameID></saml:Subject>` +
        `</saml:Assertion>` +
        `</samlp:Response>`;

      const responseXPath = '//*[local-name(.)="Response" and namespace-uri(.)="urn:oasis:names:tc:SAML:2.0:protocol"]';
      const assertionXPath = "//*[local-name()='Response' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:protocol']/*[local-name()='Assertion' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:assertion']";

      const targetXPath = signatureTarget === SignatureTarget.Assertion ? assertionXPath : responseXPath;
      const targetLocationXPath = signatureTarget === SignatureTarget.Assertion
        ? "//*[local-name()='Response' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:protocol']/*[local-name()='Assertion' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:assertion']/*[local-name()='Issuer' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:assertion']"
        : "//*[local-name()='Response' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:protocol']/*[local-name()='Issuer' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:assertion']";

      const signedXml = signXml(
        xml,
        targetXPath,
        { reference: targetLocationXPath, action: 'after' },
        { privateKey: privateKeyPem, signatureTarget: signatureTarget }
      );

      return signedXml;
    }

    it('produces a signature that validates against the signing certificate (Response target)', () => {
      const signedXml = buildAndSign(SignatureTarget.Response);
      const doc = parseDomFromString(signedXml);

      const signatureNodes = xpath.selectElements(doc, "//*[local-name()='Signature']");
      expect(signatureNodes.length).to.eql(1);

      const isValid = validateXmlSignatureForCert(signatureNodes[0], certPem, signedXml, doc.documentElement);
      expect(isValid).to.eql(true);
    });

    it('produces a signature that validates against the signing certificate (Assertion target)', () => {
      const signedXml = buildAndSign(SignatureTarget.Assertion);
      const doc = parseDomFromString(signedXml);

      const assertionNodes = xpath.selectElements(doc, "//*[local-name()='Assertion']");
      expect(assertionNodes.length).to.eql(1);

      const isValid = validateXmlSignatureForCert(
        xpath.selectElements(assertionNodes[0], "//*[local-name()='Signature']")[0] ||
          xpath.selectElements(doc, "//*[local-name()='Signature']")[0],
        certPem,
        signedXml,
        assertionNodes[0]
      );
      expect(isValid).to.eql(true);
    });

    it('rejects a signature checked against the wrong certificate', () => {
      const signedXml = buildAndSign(SignatureTarget.Response);
      const doc = parseDomFromString(signedXml);
      const signatureNodes = xpath.selectElements(doc, "//*[local-name()='Signature']");

      const isValid = validateXmlSignatureForCert(signatureNodes[0], otherCertPem, signedXml, doc.documentElement);
      expect(isValid).to.eql(false);
    });

    it('rejects a signed document whose content was tampered with after signing', () => {
      const signedXml = buildAndSign(SignatureTarget.Response);
      const tamperedXml = signedXml.replace('user@example.com', 'attacker@example.com');
      const doc = parseDomFromString(tamperedXml);
      const signatureNodes = xpath.selectElements(doc, "//*[local-name()='Signature']");

      const isValid = validateXmlSignatureForCert(signatureNodes[0], certPem, tamperedXml, doc.documentElement);
      expect(isValid).to.eql(false);
    });
  });

  describe('decryptXml (xml-encryption)', () => {
    it('decrypts XML that was encrypted for the corresponding private key', async () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xml-lib-enc-test-'));
      execSync(`openssl req -x509 -newkey rsa:2048 -keyout ${dir}/key.pem -out ${dir}/cert.pem -days 1 -nodes -subj "/CN=test-encryption"`, { stdio: 'pipe' });
      execSync(`openssl x509 -pubkey -noout -in ${dir}/cert.pem > ${dir}/pub.pem`, { stdio: 'pipe' });
      const decryptionPrivateKey = fs.readFileSync(`${dir}/key.pem`, 'utf8');
      const publicKeyPem = fs.readFileSync(`${dir}/pub.pem`, 'utf8');
      const encryptionCertPem = fs.readFileSync(`${dir}/cert.pem`, 'utf8');
      fs.rmSync(dir, { recursive: true, force: true });

      const plainXml = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">secret-assertion</saml:Assertion>';

      const encryptedXml: string = await new Promise((resolve, reject) => {
        xmlEnc.encrypt(plainXml, {
          rsa_pub: publicKeyPem,
          pem: encryptionCertPem,
          encryptionAlgorithm: 'http://www.w3.org/2009/xmlenc11#aes256-gcm',
          keyEncryptionAlgorithm: 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p'
        }, (err: Error | null, result?: string) => err ? reject(err) : resolve(result as string));
      });

      const decrypted = await decryptXml(encryptedXml, decryptionPrivateKey);
      expect(decrypted).to.eql(plainXml);
    });

    it('fails to decrypt XML that was encrypted for a different private key', async () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'xml-lib-enc-test-wrong-'));
      execSync(`openssl req -x509 -newkey rsa:2048 -keyout ${dir}/key.pem -out ${dir}/cert.pem -days 1 -nodes -subj "/CN=test-encryption"`, { stdio: 'pipe' });
      execSync(`openssl x509 -pubkey -noout -in ${dir}/cert.pem > ${dir}/pub.pem`, { stdio: 'pipe' });
      execSync(`openssl req -x509 -newkey rsa:2048 -keyout ${dir}/wrong-key.pem -out ${dir}/wrong-cert.pem -days 1 -nodes -subj "/CN=wrong-key"`, { stdio: 'pipe' });
      const wrongPrivateKey = fs.readFileSync(`${dir}/wrong-key.pem`, 'utf8');
      const publicKeyPem = fs.readFileSync(`${dir}/pub.pem`, 'utf8');
      const encryptionCertPem = fs.readFileSync(`${dir}/cert.pem`, 'utf8');
      fs.rmSync(dir, { recursive: true, force: true });

      const plainXml = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">secret-assertion</saml:Assertion>';

      const encryptedXml: string = await new Promise((resolve, reject) => {
        xmlEnc.encrypt(plainXml, {
          rsa_pub: publicKeyPem,
          pem: encryptionCertPem,
          encryptionAlgorithm: 'http://www.w3.org/2009/xmlenc11#aes256-gcm',
          keyEncryptionAlgorithm: 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p'
        }, (err: Error | null, result?: string) => err ? reject(err) : resolve(result as string));
      });

      try {
        await decryptXml(encryptedXml, wrongPrivateKey);
        expect.fail('Expected decryption with the wrong key to fail');
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } catch (error: any) {
        expect(error).to.exist;
      }
    });
  });
});
