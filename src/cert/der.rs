//! Minimal DER encoder and PKCS#10 CSR builder (ECDSA P-256) for ACME.

/// Encode a DER TLV.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut len_bytes = Vec::new();
        let mut n = len;
        while n > 0 {
            len_bytes.insert(0, (n & 0xff) as u8);
            n >>= 8;
        }
        out.push(0x80 | len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
    }
    out.extend_from_slice(content);
    out
}

pub fn concat(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for i in items {
        out.extend_from_slice(i);
    }
    out
}

pub fn sequence(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &concat(items))
}

pub fn set(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x31, &concat(items))
}

pub fn oid(bytes: &[u8]) -> Vec<u8> {
    tlv(0x06, bytes)
}

pub fn utf8_string(s: &str) -> Vec<u8> {
    tlv(0x0c, s.as_bytes())
}

pub fn octet_string(bytes: &[u8]) -> Vec<u8> {
    tlv(0x04, bytes)
}

/// BIT STRING with 0 unused bits.
pub fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(bytes.len() + 1);
    content.push(0x00);
    content.extend_from_slice(bytes);
    tlv(0x03, &content)
}

// OID encodings
pub const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
pub const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
pub const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
pub const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
pub const OID_EXTENSION_REQUEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
pub const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// Build a PKCS#10 CertificationRequest (DER) for `domain` signed with `secret` (ES256).
pub fn build_csr_der(secret: &p256::SecretKey, domain: &str) -> Result<Vec<u8>, String> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use signature::Signer;

    let public = secret.public_key();
    let point = public.to_encoded_point(false);
    let spki = sequence(&[
        sequence(&[oid(OID_EC_PUBLIC_KEY), oid(OID_PRIME256V1)]),
        bit_string(point.as_bytes()),
    ]);
    let subject = sequence(&[set(&[sequence(&[oid(OID_COMMON_NAME), utf8_string(domain)])])]);

    // SubjectAltName ::= SEQUENCE { dNSName [2] IMPLICIT IA5String }
    let san_value = sequence(&[tlv(0x82, domain.as_bytes())]);
    // Extension ::= SEQUENCE { extnID, extnValue OCTET STRING }
    let san_ext = sequence(&[oid(OID_SUBJECT_ALT_NAME), octet_string(&san_value)]);
    // Attribute ::= SEQUENCE { type extensionRequest, values SET { SEQUENCE OF Extension } }
    let attr = sequence(&[oid(OID_EXTENSION_REQUEST), set(&[sequence(&[san_ext])])]);
    let attributes = tlv(0xa0, &attr);

    // CertificationRequestInfo
    let cri = sequence(&[
        tlv(0x02, &[0x00]), // version 0
        subject,
        spki,
        attributes,
    ]);

    let signing_key = p256::ecdsa::SigningKey::from_slice(&secret.to_bytes()).map_err(|e| format!("invalid EC key: {}", e))?;
    let sig: p256::ecdsa::Signature = signing_key.sign(&cri);
    let sig_der = sig.to_der();
    let alg = sequence(&[oid(OID_ECDSA_WITH_SHA256)]);
    Ok(sequence(&[cri, alg, bit_string(sig_der.as_bytes())]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_length_encoding() {
        assert_eq!(tlv(0x02, &[0x01]), vec![0x02, 0x01, 0x01]);
        let big = vec![0u8; 200];
        let enc = tlv(0x04, &big);
        assert_eq!(&enc[..3], &[0x04, 0x81, 200]);
    }

    #[test]
    fn csr_is_valid_pkcs10() {
        use p256::elliptic_curve::rand_core::OsRng;
        use signature::Verifier;
        use x509_parser::prelude::FromDer;
        let sk = p256::SecretKey::random(&mut OsRng);
        let der = build_csr_der(&sk, "node1.example.com").unwrap();
        // Parse back with x509-parser to prove structural validity.
        let (rem, csr) = x509_parser::certification_request::X509CertificationRequest::from_der(&der).unwrap();
        assert!(rem.is_empty());
        let cn = csr.certification_request_info.subject.to_string();
        assert!(cn.contains("node1.example.com"), "subject: {}", cn);

        // Extract CertificationRequestInfo and the signature from the DER to verify ES256 ourselves.
        fn read_tlv(buf: &[u8], off: usize) -> (u8, usize, usize) {
            let tag = buf[off];
            let l0 = buf[off + 1] as usize;
            if l0 < 0x80 {
                (tag, 2, l0)
            } else {
                let n = l0 & 0x7f;
                let mut len = 0usize;
                for i in 0..n {
                    len = (len << 8) | buf[off + 2 + i] as usize;
                }
                (tag, 2 + n, len)
            }
        }
        let (tag, h, l) = read_tlv(&der, 0);
        assert_eq!(tag, 0x30);
        let content_start = h;
        let content_end = h + l;
        assert_eq!(content_end, der.len());
        let (_, cri_h, cri_l) = read_tlv(&der, content_start);
        let cri = &der[content_start..content_start + cri_h + cri_l];
        let alg_off = content_start + cri_h + cri_l;
        let (alg_tag, alg_h, alg_l) = read_tlv(&der, alg_off);
        assert_eq!(alg_tag, 0x30);
        let sig_off = alg_off + alg_h + alg_l;
        let (sig_tag, sig_h, sig_l) = read_tlv(&der, sig_off);
        assert_eq!(sig_tag, 0x03);
        let sig_der = &der[sig_off + sig_h + 1..sig_off + sig_h + sig_l]; // skip unused-bits byte
        let sig = p256::ecdsa::Signature::from_der(sig_der).unwrap();
        let pk = sk.public_key();
        let vk = p256::ecdsa::VerifyingKey::from_affine(*pk.as_affine()).unwrap();
        vk.verify(cri, &sig).unwrap();
        assert!(!sig.to_bytes().is_empty());
    }
}
