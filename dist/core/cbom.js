/**
 * Zero-Dependency Dependency-Level CycloneDX 1.6 CBOM (Cryptographic Bill of Materials)
 * generator (NIST PQC / EO 14412 / EU CRA Annex I readiness).
 *
 * IMPORTANT SCOPE BOUNDARY (FTC § 5 Truth-in-Advertising):
 * Generates a Dependency-Level CycloneDX 1.6 CBOM strictly via deterministic lockfile /
 * manifest package analysis (`detectionBasis: "dependency_lockfile_heuristic"`) — NOT
 * source-code AST or call-graph inspection.
 */

import { generateCycloneDxSbom } from './sbom.js';
                                                     
import { deduplicateComponents } from './lockfiles.js';
             
              
                  
             
              
                     
                            
                      
                   
                
                    

export const CBOM_SCOPE_DISCLAIMER =
  'Dependency-Level CycloneDX 1.6 CBOM generated via deterministic lockfile/manifest package analysis (detectionBasis: "dependency_lockfile_heuristic") — NOT source-code AST or call-graph inspection. Informational engineering inventory only; not legal counsel or regulatory certification.';

                                
                                                  
               

                             
                              
                                                                                  
                
                        
                          
                          
                       
                                 
                 
                                 
                                   
                               
                               
                    
 

/**
 * Curated, high-precision zero-dependency catalog of classical / quantum-impacted
 * cryptographic packages across npm, PyPI, Cargo, Go, and Maven.
 */
const CRYPTO_PACKAGE_RULES                               = [
  // ---- npm ----
  {
    ecosystem: 'npm',
    match: 'elliptic',
    algorithmFamily: 'ECC (ECDSA / ECDH)',
    primitive: 'signature',
    primitives: ['ECDSA', 'ECDH', 'secp256k1', 'P-256'],
    parameterSetIdentifier: 'ECDSA-secp256k1 / P-256',
    curve: 'secp256k1',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) for signatures / ML-KEM (FIPS 203) for key exchange',
    rationale: 'Pure-JS elliptic-curve signatures and ECDH are broken in polynomial time by Shor’s algorithm.',
  },
  {
    ecosystem: 'npm',
    match: 'node-forge',
    algorithmFamily: 'RSA / X.509 PKI / AES',
    primitive: 'pke',
    primitives: ['RSA', 'ECDSA', 'X.509', 'PKCS#12', 'AES'],
    parameterSetIdentifier: 'RSA-2048 / RSA-4096',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) + ML-KEM (FIPS 203) hybrid PKI & AES-256',
    rationale: 'Implements classical RSA keygen, signing, encryption, and X.509 certificate chains vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'npm',
    match: 'jsonwebtoken',
    algorithmFamily: 'JWT Asymmetric Signing (RSA / ECDSA / EdDSA)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256', 'PS256', 'HS256'],
    parameterSetIdentifier: 'RS256 / ES256',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) hybrid JWT / JOSE signatures',
    rationale: 'Commonly used for RSA/ECDSA JWT signing and verification vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'npm',
    match: 'jsrsasign',
    algorithmFamily: 'RSA / ECDSA / X.509 / JWS',
    primitive: 'signature',
    primitives: ['RSA', 'ECDSA', 'X.509', 'JWS'],
    parameterSetIdentifier: 'RSA-2048 / ECDSA-P256',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) + ML-KEM (FIPS 203)',
    rationale: 'Classical RSA/ECDSA ASN.1, X.509, and JWS library vulnerable to quantum factoring and discrete log.',
  },
  {
    ecosystem: 'npm',
    match: 'crypto-js',
    algorithmFamily: 'Symmetric (AES / 3DES / RC4 / SHA / HMAC)',
    primitive: 'block-cipher',
    primitives: ['AES', 'SHA-256', 'HMAC', 'PBKDF2', 'DES', 'MD5'],
    parameterSetIdentifier: 'AES-128 / AES-256',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 1,
    quantumRisk: 'quantum_weakened_symmetric',
    recommendedPqcTarget: 'AES-256-GCM + SHA-384/SHA-512 via native WebCrypto (retire AES-128/DES/MD5)',
    rationale: 'Symmetric 128-bit keys lose half their effective security to Grover’s algorithm; also bundles legacy MD5/SHA-1/DES.',
  },
  {
    ecosystem: 'npm',
    match: 'rsa',
    algorithmFamily: 'RSA',
    primitive: 'pke',
    primitives: ['RSA'],
    parameterSetIdentifier: 'RSA-2048',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-KEM (FIPS 203) / ML-DSA (FIPS 204)',
    rationale: 'Classical RSA public-key encryption and signatures are broken by Shor’s algorithm.',
  },
  {
    ecosystem: 'npm',
    match: 'node-rsa',
    algorithmFamily: 'RSA',
    primitive: 'pke',
    primitives: ['RSA-OAEP', 'RSA-PKCS1v15'],
    parameterSetIdentifier: 'RSA-2048',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-KEM (FIPS 203) / ML-DSA (FIPS 204)',
    rationale: 'Classical RSA encryption and signing library vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'npm',
    match: 'secp256k1',
    algorithmFamily: 'ECC (secp256k1)',
    primitive: 'signature',
    primitives: ['ECDSA', 'ECDH', 'secp256k1'],
    parameterSetIdentifier: 'secp256k1',
    curve: 'secp256k1',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) / SLH-DSA (FIPS 205)',
    rationale: 'Elliptic-curve discrete logarithm over secp256k1 is broken by Shor’s algorithm.',
  },
  {
    ecosystem: 'npm',
    match: 'ecdsa',
    algorithmFamily: 'ECC (ECDSA)',
    primitive: 'signature',
    primitives: ['ECDSA'],
    parameterSetIdentifier: 'ECDSA-P256 / secp256k1',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204)',
    rationale: 'Classical ECDSA digital signatures are vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'npm',
    match: 'ecdsa-sig-formatter',
    algorithmFamily: 'ECC (ECDSA JOSE/DER)',
    primitive: 'signature',
    primitives: ['ECDSA'],
    parameterSetIdentifier: 'ES256 / ES384 / ES512',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204)',
    rationale: 'Companion formatter for classical ECDSA JWT/JWS signatures.',
  },
  {
    ecosystem: 'npm',
    match: 'sshpk',
    algorithmFamily: 'SSH Public Key (RSA / ECDSA / Ed25519 / DSA)',
    primitive: 'signature',
    primitives: ['RSA', 'ECDSA', 'Ed25519', 'DSA'],
    parameterSetIdentifier: 'SSH-RSA / SSH-ED25519',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Hybrid ML-DSA (FIPS 204) + ML-KEM (FIPS 203) SSH key exchange',
    rationale: 'Parses and verifies classical SSH asymmetric keys vulnerable to quantum attacks.',
  },
  {
    ecosystem: 'npm',
    match: 'pem',
    algorithmFamily: 'X.509 / RSA / TLS Certificates',
    primitive: 'pke',
    primitives: ['X.509', 'RSA', 'CSR'],
    parameterSetIdentifier: 'X.509-RSA-2048',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Hybrid X.509 with ML-DSA (FIPS 204)',
    rationale: 'Generates classical OpenSSL RSA/ECDSA keys and X.509 certificates.',
  },
  {
    ecosystem: 'npm',
    match: 'jose',
    algorithmFamily: 'JOSE / JWS / JWE (RSA / ECDSA / EdDSA / ECDH-ES)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256', 'EdDSA', 'ECDH-ES', 'A256GCM'],
    parameterSetIdentifier: 'JOSE-RS256 / ES256 / EdDSA',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) / ML-KEM (FIPS 203) JOSE PQC profiles + AES-256-GCM',
    rationale: 'JOSE signing and key-agreement primitives rely on classical RSA/ECC/Ed25519 asymmetric crypto.',
  },
  {
    ecosystem: 'npm',
    match: 'tweetnacl',
    algorithmFamily: 'Ed25519 / X25519 / XSalsa20-Poly1305',
    primitive: 'key-agree',
    primitives: ['Ed25519', 'X25519', 'XSalsa20-Poly1305'],
    parameterSetIdentifier: 'Curve25519 / Ed25519',
    curve: 'Curve25519',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Hybrid X25519+ML-KEM-768 (FIPS 203) & Ed25519+ML-DSA-65 (FIPS 204)',
    rationale: 'Curve25519/Ed25519 asymmetric primitives are vulnerable to Shor’s algorithm (harvest-now-decrypt-later risk for X25519 box).',
  },
  {
    ecosystem: 'npm',
    match: '@noble/curves',
    algorithmFamily: 'ECC (Ed25519 / X25519 / secp256k1 / P-256 / BLS12-381)',
    primitive: 'signature',
    primitives: ['Ed25519', 'X25519', 'secp256k1', 'P-256', 'BLS12-381'],
    parameterSetIdentifier: 'Curve25519 / NIST-P256',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Pair with @noble/post-quantum ML-DSA (FIPS 204) & ML-KEM (FIPS 203)',
    rationale: 'Classical elliptic curves are vulnerable to Shor’s algorithm; migrate long-lived signatures and KEMs to hybrid PQC.',
  },
  {
    ecosystem: 'npm',
    match: '@noble/ed25519',
    algorithmFamily: 'Ed25519',
    primitive: 'signature',
    primitives: ['Ed25519'],
    parameterSetIdentifier: 'Ed25519',
    curve: 'Edwards25519',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Hybrid Ed25519 + ML-DSA-65 (FIPS 204)',
    rationale: 'Classical Ed25519 signatures require ML-DSA co-signing for post-quantum longevity.',
  },
  {
    ecosystem: 'npm',
    match: '@noble/secp256k1',
    algorithmFamily: 'ECC (secp256k1)',
    primitive: 'signature',
    primitives: ['ECDSA', 'Schnorr', 'ECDH'],
    parameterSetIdentifier: 'secp256k1',
    curve: 'secp256k1',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) / ML-KEM (FIPS 203)',
    rationale: 'Classical secp256k1 ECC is broken by Shor’s algorithm.',
  },
  {
    ecosystem: 'npm',
    match: '@noble/post-quantum',
    algorithmFamily: 'NIST PQC (ML-DSA / ML-KEM / SLH-DSA)',
    primitive: 'kem',
    primitives: ['ML-KEM', 'ML-DSA', 'SLH-DSA'],
    parameterSetIdentifier: 'ML-KEM-768 / ML-DSA-65',
    classicalSecurityLevel: 192,
    nistQuantumSecurityLevel: 3,
    quantumRisk: 'pqc_capable_or_hybrid',
    recommendedPqcTarget: 'Maintain FIPS 203/204/205 parameter sets and hybrid transition policy',
    rationale: 'Implements NIST-standardized post-quantum ML-KEM, ML-DSA, and SLH-DSA primitives.',
  },
  {
    ecosystem: 'npm',
    match: 'openpgp',
    algorithmFamily: 'OpenPGP (RSA / ECC / ElGamal / AES)',
    primitive: 'pke',
    primitives: ['RSA', 'ECC', 'Ed25519', 'X25519', 'AES'],
    parameterSetIdentifier: 'OpenPGP-RSA / Curve25519',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'OpenPGP PQC draft (ML-KEM + ML-DSA) / AES-256',
    rationale: 'Default OpenPGP RSA/Curve25519 encryption creates harvest-now-decrypt-later exposure.',
  },
  {
    ecosystem: 'npm',
    match: 'jwks-rsa',
    algorithmFamily: 'JWKS / RSA / ECDSA Key Resolution',
    primitive: 'signature',
    primitives: ['RSA', 'ECDSA', 'JWKS'],
    parameterSetIdentifier: 'RS256 / ES256',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) AKP JWKS support',
    rationale: 'Resolves classical RSA/ECC JWKS keys for token verification.',
  },
  {
    ecosystem: 'npm',
    match: 'jws',
    algorithmFamily: 'JWS (RSA / ECDSA / HMAC)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256', 'HS256'],
    parameterSetIdentifier: 'RS256 / ES256',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) hybrid signatures',
    rationale: 'Signs and verifies classical RSA/ECDSA JSON Web Signatures.',
  },
  {
    ecosystem: 'npm',
    match: 'libsodium-wrappers',
    algorithmFamily: 'Ed25519 / X25519 / ChaCha20-Poly1305',
    primitive: 'key-agree',
    primitives: ['Ed25519', 'X25519', 'XChaCha20-Poly1305'],
    parameterSetIdentifier: 'Curve25519 / Ed25519',
    curve: 'Curve25519',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Hybrid X25519+ML-KEM-768 (FIPS 203) & Ed25519+ML-DSA-65 (FIPS 204)',
    rationale: 'Public-key box/sign primitives rely on Curve25519/Ed25519 vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'npm',
    match: 'sodium-native',
    algorithmFamily: 'Ed25519 / X25519 / ChaCha20-Poly1305',
    primitive: 'key-agree',
    primitives: ['Ed25519', 'X25519', 'XChaCha20-Poly1305'],
    parameterSetIdentifier: 'Curve25519 / Ed25519',
    curve: 'Curve25519',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Hybrid X25519+ML-KEM-768 (FIPS 203) & Ed25519+ML-DSA-65 (FIPS 204)',
    rationale: 'Native libsodium bindings exposing classical Curve25519/Ed25519 asymmetric primitives.',
  },
  {
    ecosystem: 'npm',
    match: 'browserify-rsa',
    algorithmFamily: 'RSA',
    primitive: 'pke',
    primitives: ['RSA'],
    parameterSetIdentifier: 'RSA-2048',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-KEM (FIPS 203) / ML-DSA (FIPS 204)',
    rationale: 'Browserify classical RSA implementation vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'npm',
    match: 'browserify-sign',
    algorithmFamily: 'RSA / ECDSA / DSA',
    primitive: 'signature',
    primitives: ['RSA', 'ECDSA', 'DSA'],
    parameterSetIdentifier: 'RSA / ECDSA',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204)',
    rationale: 'Classical RSA/ECDSA/DSA signing polyfill.',
  },
  {
    ecosystem: 'npm',
    match: 'diffie-hellman',
    algorithmFamily: 'Finite-Field Diffie-Hellman (DH)',
    primitive: 'key-agree',
    primitives: ['DH'],
    parameterSetIdentifier: 'MODP-2048',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-KEM-768 (FIPS 203)',
    rationale: 'Finite-field Diffie-Hellman key exchange is broken by Shor’s algorithm.',
  },
  {
    ecosystem: 'npm',
    match: 'create-ecdh',
    algorithmFamily: 'ECDH',
    primitive: 'key-agree',
    primitives: ['ECDH'],
    parameterSetIdentifier: 'ECDH-P256',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Hybrid ECDH + ML-KEM-768 (FIPS 203)',
    rationale: 'Classical ECDH key agreement is exposed to harvest-now-decrypt-later attacks.',
  },
  {
    ecosystem: 'npm',
    match: 'md5',
    algorithmFamily: 'Legacy Broken Hash (MD5)',
    primitive: 'hash',
    primitives: ['MD5'],
    parameterSetIdentifier: 'MD5',
    classicalSecurityLevel: 0,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'legacy_broken_primitive',
    recommendedPqcTarget: 'SHA-256 / SHA-384 / SHA-3-256',
    rationale: 'MD5 is classically collision-broken and prohibited for integrity or security uses.',
  },
  {
    ecosystem: 'npm',
    match: 'sha1',
    algorithmFamily: 'Legacy Broken Hash (SHA-1)',
    primitive: 'hash',
    primitives: ['SHA-1'],
    parameterSetIdentifier: 'SHA-1',
    classicalSecurityLevel: 0,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'legacy_broken_primitive',
    recommendedPqcTarget: 'SHA-256 / SHA-384 / SHA-3-256',
    rationale: 'SHA-1 is classically collision-broken and deprecated by NIST SP 800-131A.',
  },
  {
    ecosystem: 'npm',
    match: 'aes-js',
    algorithmFamily: 'Symmetric (AES)',
    primitive: 'block-cipher',
    primitives: ['AES'],
    parameterSetIdentifier: 'AES-128 / AES-256',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 1,
    quantumRisk: 'quantum_weakened_symmetric',
    recommendedPqcTarget: 'AES-256-GCM (WebCrypto native)',
    rationale: 'Ensure 256-bit keys and authenticated encryption (GCM) to resist Grover’s speedup.',
  },
  {
    ecosystem: 'npm',
    match: 'des.js',
    algorithmFamily: 'Legacy Broken Cipher (DES / 3DES)',
    primitive: 'block-cipher',
    primitives: ['DES', '3DES'],
    parameterSetIdentifier: 'DES-56 / 3DES',
    classicalSecurityLevel: 0,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'legacy_broken_primitive',
    recommendedPqcTarget: 'AES-256-GCM',
    rationale: 'DES/3DES are classically weak/deprecated and must be replaced with AES-256.',
  },

  // ---- PyPI (PEP 503 normalized lowercase hyphen) ----
  {
    ecosystem: 'pypi',
    match: 'cryptography',
    algorithmFamily: 'RSA / ECC / Ed25519 / X25519 / X.509 / AES',
    primitive: 'pke',
    primitives: ['RSA', 'ECDSA', 'ECDH', 'Ed25519', 'X25519', 'AES-GCM'],
    parameterSetIdentifier: 'RSA-2048 / P-256 / Curve25519',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) + ML-KEM (FIPS 203) via OpenSSL 3.5+ / hybrid wrappers + AES-256',
    rationale: 'Primary Python asymmetric PKI, RSA, ECDSA, and X.509 library; inventory all asymmetric keys for PQC migration.',
  },
  {
    ecosystem: 'pypi',
    match: 'pycryptodome',
    algorithmFamily: 'RSA / ECC / DSA / AES / SHA',
    primitive: 'pke',
    primitives: ['RSA', 'ECC', 'DSA', 'AES', 'ChaCha20'],
    parameterSetIdentifier: 'RSA-2048 / NIST-P256',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-KEM (FIPS 203) / ML-DSA (FIPS 204) + AES-256-GCM',
    rationale: 'Implements classical RSA/ECC/DSA asymmetric algorithms vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'pypi',
    match: 'pycryptodomex',
    algorithmFamily: 'RSA / ECC / DSA / AES / SHA',
    primitive: 'pke',
    primitives: ['RSA', 'ECC', 'DSA', 'AES'],
    parameterSetIdentifier: 'RSA-2048 / NIST-P256',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-KEM (FIPS 203) / ML-DSA (FIPS 204) + AES-256-GCM',
    rationale: 'Standalone Cryptodome namespace providing classical RSA/ECC/DSA primitives.',
  },
  {
    ecosystem: 'pypi',
    match: 'rsa',
    algorithmFamily: 'RSA',
    primitive: 'pke',
    primitives: ['RSA-PKCS1v15'],
    parameterSetIdentifier: 'RSA-2048',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-KEM (FIPS 203) / ML-DSA (FIPS 204)',
    rationale: 'Pure-Python RSA implementation vulnerable to Shor’s algorithm (and classical Bleichenbacher pitfalls).',
  },
  {
    ecosystem: 'pypi',
    match: 'ecdsa',
    algorithmFamily: 'ECC (ECDSA / ECDH)',
    primitive: 'signature',
    primitives: ['ECDSA', 'ECDH'],
    parameterSetIdentifier: 'NIST-P256 / secp256k1',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) / ML-KEM (FIPS 203)',
    rationale: 'Pure-Python classical ECDSA/ECDH vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'pypi',
    match: 'pyjwt',
    algorithmFamily: 'JWT Asymmetric Signing (RSA / ECDSA / EdDSA)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256', 'PS256', 'EdDSA'],
    parameterSetIdentifier: 'RS256 / ES256',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) hybrid JWT signatures',
    rationale: 'Signs and verifies classical RSA/ECDSA/EdDSA tokens vulnerable to quantum forgery.',
  },
  {
    ecosystem: 'pypi',
    match: 'paramiko',
    algorithmFamily: 'SSHv2 (RSA / ECDSA / Ed25519 / DH / Curve25519)',
    primitive: 'key-agree',
    primitives: ['SSH-KEX', 'RSA', 'ECDSA', 'Ed25519', 'DH'],
    parameterSetIdentifier: 'curve25519-sha256 / rsa-sha2',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Hybrid sntrup761 / mlkem768x25519-sha256 SSH KEX + ML-DSA host auth',
    rationale: 'Classical SSH key exchange exposes recorded SSH sessions to harvest-now-decrypt-later attacks.',
  },
  {
    ecosystem: 'pypi',
    match: 'pyopenssl',
    algorithmFamily: 'TLS / X.509 / RSA / ECC',
    primitive: 'key-agree',
    primitives: ['TLS', 'X.509', 'RSA', 'ECDSA', 'ECDHE'],
    parameterSetIdentifier: 'TLS-ECDHE-RSA / ECDSA',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'TLS 1.3 with X25519MLKEM768 (FIPS 203) & ML-DSA (FIPS 204) certificates',
    rationale: 'Python wrapper around OpenSSL TLS/X.509 classical handshakes and certificates.',
  },
  {
    ecosystem: 'pypi',
    match: 'm2crypto',
    algorithmFamily: 'OpenSSL RSA / DSA / EC / DH / S/MIME',
    primitive: 'pke',
    primitives: ['RSA', 'DSA', 'ECDSA', 'DH', 'SMIME'],
    parameterSetIdentifier: 'RSA-2048 / ECDSA',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-KEM (FIPS 203) + ML-DSA (FIPS 204) + AES-256',
    rationale: 'Classical OpenSSL C-extension crypto wrapper covering RSA/DSA/EC/DH.',
  },
  {
    ecosystem: 'pypi',
    match: 'pynacl',
    algorithmFamily: 'Ed25519 / X25519 / XSalsa20-Poly1305',
    primitive: 'key-agree',
    primitives: ['Ed25519', 'X25519', 'XSalsa20-Poly1305'],
    parameterSetIdentifier: 'Curve25519 / Ed25519',
    curve: 'Curve25519',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Hybrid X25519+ML-KEM-768 (FIPS 203) & Ed25519+ML-DSA-65 (FIPS 204)',
    rationale: 'Libsodium Curve25519/Ed25519 public-key primitives are vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'pypi',
    match: 'python-jose',
    algorithmFamily: 'JOSE / JWS / JWE (RSA / ECDSA)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256', 'RSA-OAEP'],
    parameterSetIdentifier: 'RS256 / ES256',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) / ML-KEM (FIPS 203)',
    rationale: 'Classical RSA/ECDSA JOSE library.',
  },
  {
    ecosystem: 'pypi',
    match: 'jwcrypto',
    algorithmFamily: 'JWK / JWS / JWE (RSA / ECC)',
    primitive: 'signature',
    primitives: ['RSA', 'ECDSA', 'ECDH-ES'],
    parameterSetIdentifier: 'RS256 / ES256 / ECDH-ES',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) / ML-KEM (FIPS 203)',
    rationale: 'Classical JWS/JWE implementation.',
  },

  // ---- Cargo (Rust) ----
  {
    ecosystem: 'cargo',
    match: 'rsa',
    algorithmFamily: 'RSA',
    primitive: 'pke',
    primitives: ['RSA-OAEP', 'RSA-PSS', 'PKCS1v15'],
    parameterSetIdentifier: 'RSA-2048 / RSA-4096',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-KEM (FIPS 203) / ML-DSA (FIPS 204) (e.g. ml-kem / ml-dsa RustCrypto crates)',
    rationale: 'Pure-Rust classical RSA implementation broken by Shor’s algorithm.',
  },
  {
    ecosystem: 'cargo',
    match: 'ring',
    algorithmFamily: 'RSA / ECDSA / Ed25519 / X25519 / AES-GCM',
    primitive: 'key-agree',
    primitives: ['RSA', 'ECDSA', 'Ed25519', 'X25519', 'AES-GCM', 'ChaCha20-Poly1305'],
    parameterSetIdentifier: 'Ed25519 / X25519 / P-256 / RSA',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Migrate asymmetric paths to aws-lc-rs / ML-KEM-768 (FIPS 203) & ML-DSA-65 (FIPS 204)',
    rationale: 'Classical BoringSSL-derived crypto primitives without native FIPS 203/204 PQC algorithms.',
  },
  {
    ecosystem: 'cargo',
    match: 'ed25519-dalek',
    algorithmFamily: 'Ed25519',
    primitive: 'signature',
    primitives: ['Ed25519'],
    parameterSetIdentifier: 'Ed25519',
    curve: 'Edwards25519',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Hybrid Ed25519 + ML-DSA-65 (FIPS 204)',
    rationale: 'Classical Ed25519 digital signatures vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'cargo',
    match: 'x25519-dalek',
    algorithmFamily: 'X25519 ECDH',
    primitive: 'key-agree',
    primitives: ['X25519'],
    parameterSetIdentifier: 'X25519',
    curve: 'Curve25519',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Hybrid X25519 + ML-KEM-768 (FIPS 203)',
    rationale: 'Classical X25519 key agreement is directly exposed to harvest-now-decrypt-later capture.',
  },
  {
    ecosystem: 'cargo',
    match: 'k256',
    algorithmFamily: 'ECC (secp256k1)',
    primitive: 'signature',
    primitives: ['ECDSA', 'ECDH', 'secp256k1'],
    parameterSetIdentifier: 'secp256k1',
    curve: 'secp256k1',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) / ML-KEM (FIPS 203)',
    rationale: 'Classical secp256k1 elliptic curve vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'cargo',
    match: 'p256',
    algorithmFamily: 'ECC (NIST P-256)',
    primitive: 'signature',
    primitives: ['ECDSA', 'ECDH', 'P-256'],
    parameterSetIdentifier: 'NIST-P256',
    curve: 'P-256',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA-65 (FIPS 204) / ML-KEM-768 (FIPS 203)',
    rationale: 'Classical NIST P-256 ECDSA/ECDH vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'cargo',
    match: 'p384',
    algorithmFamily: 'ECC (NIST P-384)',
    primitive: 'signature',
    primitives: ['ECDSA', 'ECDH', 'P-384'],
    parameterSetIdentifier: 'NIST-P384',
    curve: 'P-384',
    classicalSecurityLevel: 192,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA-87 (FIPS 204) / ML-KEM-1024 (FIPS 203)',
    rationale: 'Classical NIST P-384 ECDSA/ECDH vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'cargo',
    match: 'ecdsa',
    algorithmFamily: 'ECC (ECDSA)',
    primitive: 'signature',
    primitives: ['ECDSA'],
    parameterSetIdentifier: 'ECDSA',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204)',
    rationale: 'Generic RustCrypto ECDSA trait/implementation for classical curves.',
  },
  {
    ecosystem: 'cargo',
    match: 'openssl',
    algorithmFamily: 'OpenSSL TLS / X.509 / RSA / ECC',
    primitive: 'key-agree',
    primitives: ['TLS', 'RSA', 'ECDSA', 'ECDHE', 'X.509'],
    parameterSetIdentifier: 'OpenSSL-Classical-PKI',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Upgrade to OpenSSL 3.5+ with ML-KEM (FIPS 203) & ML-DSA (FIPS 204)',
    rationale: 'Rust OpenSSL bindings default to classical RSA/ECDHE unless explicitly configured for OpenSSL 3.5+ PQC.',
  },
  {
    ecosystem: 'cargo',
    match: 'rustls',
    algorithmFamily: 'TLS 1.2 / 1.3 (X25519 / ECDHE / RSA / ECDSA)',
    primitive: 'key-agree',
    primitives: ['TLS-1.3', 'X25519', 'ECDHE', 'RSA', 'ECDSA'],
    parameterSetIdentifier: 'TLS-X25519 / X25519MLKEM768',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Enable rustls X25519MLKEM768 (FIPS 203) hybrid KEX via aws-lc-rs provider + ML-DSA certs',
    rationale: 'TLS stack requiring explicit hybrid ML-KEM key exchange enablement and PQC certificate readiness.',
  },
  {
    ecosystem: 'cargo',
    match: 'jsonwebtoken',
    algorithmFamily: 'JWT Asymmetric Signing (RSA / ECDSA / EdDSA)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256', 'EdDSA'],
    parameterSetIdentifier: 'RS256 / ES256 / EdDSA',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) hybrid signatures',
    rationale: 'Classical JWT asymmetric signing crate.',
  },
  {
    ecosystem: 'cargo',
    match: 'secp256k1',
    algorithmFamily: 'ECC (secp256k1)',
    primitive: 'signature',
    primitives: ['ECDSA', 'Schnorr', 'ECDH'],
    parameterSetIdentifier: 'secp256k1',
    curve: 'secp256k1',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) / SLH-DSA (FIPS 205)',
    rationale: 'libsecp256k1 bindings for classical ECDSA/Schnorr signatures.',
  },
  {
    ecosystem: 'cargo',
    match: 'aes',
    algorithmFamily: 'Symmetric (AES)',
    primitive: 'block-cipher',
    primitives: ['AES-128', 'AES-256'],
    parameterSetIdentifier: 'AES-128 / AES-256',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 1,
    quantumRisk: 'quantum_weakened_symmetric',
    recommendedPqcTarget: 'AES-256-GCM (avoid 128-bit keys under Grover’s bound)',
    rationale: 'Grover’s algorithm halves symmetric key strength; standardize on AES-256.',
  },
  {
    ecosystem: 'cargo',
    match: 'aes-gcm',
    algorithmFamily: 'Symmetric AEAD (AES-GCM)',
    primitive: 'ae',
    primitives: ['AES-128-GCM', 'AES-256-GCM'],
    parameterSetIdentifier: 'AES-GCM',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 1,
    quantumRisk: 'quantum_weakened_symmetric',
    recommendedPqcTarget: 'AES-256-GCM',
    rationale: 'Verify AES-256-GCM key size (128-bit quantum security under Grover’s algorithm).',
  },
  {
    ecosystem: 'cargo',
    match: 'sha1',
    algorithmFamily: 'Legacy Broken Hash (SHA-1)',
    primitive: 'hash',
    primitives: ['SHA-1'],
    parameterSetIdentifier: 'SHA-1',
    classicalSecurityLevel: 0,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'legacy_broken_primitive',
    recommendedPqcTarget: 'SHA-256 / SHA-384 / SHA-3-256',
    rationale: 'SHA-1 is classically collision-broken.',
  },
  {
    ecosystem: 'cargo',
    match: 'md-5',
    algorithmFamily: 'Legacy Broken Hash (MD5)',
    primitive: 'hash',
    primitives: ['MD5'],
    parameterSetIdentifier: 'MD5',
    classicalSecurityLevel: 0,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'legacy_broken_primitive',
    recommendedPqcTarget: 'SHA-256 / SHA-384 / SHA-3-256',
    rationale: 'MD5 is classically collision-broken.',
  },

  // ---- Go ----
  {
    ecosystem: 'golang',
    match: 'golang.org/x/crypto',
    matchPrefix: true,
    algorithmFamily: 'SSH / Curve25519 / Ed25519 / OpenPGP / NaCl / ChaCha20',
    primitive: 'key-agree',
    primitives: ['SSH', 'X25519', 'Ed25519', 'NaCl', 'ChaCha20-Poly1305'],
    parameterSetIdentifier: 'Curve25519 / Ed25519 / SSH',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Go stdlib crypto/mlkem (FIPS 203) + hybrid mlkem768x25519 SSH KEX + ML-DSA (FIPS 204)',
    rationale: 'Widely used for classical SSH, Curve25519, and NaCl asymmetric exchanges; audit SSH/KEX/signature usages.',
  },
  {
    ecosystem: 'golang',
    match: 'github.com/golang-jwt/jwt',
    matchPrefix: true,
    algorithmFamily: 'JWT Asymmetric Signing (RSA / ECDSA / EdDSA)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256', 'EdDSA'],
    parameterSetIdentifier: 'RS256 / ES256 / EdDSA',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) hybrid JWT signatures',
    rationale: 'Signs and validates classical RSA/ECDSA/EdDSA JWTs vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'golang',
    match: 'github.com/dgrijalva/jwt-go',
    matchPrefix: true,
    algorithmFamily: 'JWT Asymmetric Signing (RSA / ECDSA)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256'],
    parameterSetIdentifier: 'RS256 / ES256',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Migrate off deprecated jwt-go to ML-DSA (FIPS 204) capable signing',
    rationale: 'Unmaintained classical JWT library relying on quantum-vulnerable RSA/ECDSA.',
  },
  {
    ecosystem: 'golang',
    match: 'github.com/lestrrat-go/jwx',
    matchPrefix: true,
    algorithmFamily: 'JOSE / JWS / JWE (RSA / ECDSA / EdDSA / ECDH-ES)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256', 'EdDSA', 'ECDH-ES'],
    parameterSetIdentifier: 'JOSE-RS256 / ES256 / ECDH-ES',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) + ML-KEM (FIPS 203) JOSE profiles',
    rationale: 'JWS/JWE suite built around classical RSA/ECDSA/ECDH-ES asymmetric keys.',
  },
  {
    ecosystem: 'golang',
    match: 'github.com/go-jose/go-jose',
    matchPrefix: true,
    algorithmFamily: 'JOSE / JWS / JWE (RSA / ECDSA / ECDH-ES)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256', 'ECDH-ES'],
    parameterSetIdentifier: 'JOSE-RS256 / ES256',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) + ML-KEM (FIPS 203)',
    rationale: 'Classical JOSE signature and encryption library.',
  },
  {
    ecosystem: 'golang',
    match: 'filippo.io/edwards25519',
    matchPrefix: true,
    algorithmFamily: 'Ed25519',
    primitive: 'signature',
    primitives: ['Ed25519'],
    parameterSetIdentifier: 'Ed25519',
    curve: 'Edwards25519',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Hybrid Ed25519 + ML-DSA-65 (FIPS 204)',
    rationale: 'Low-level Edwards25519 curve arithmetic vulnerable to Shor’s algorithm.',
  },
  {
    ecosystem: 'golang',
    match: 'github.com/cloudflare/circl',
    matchPrefix: true,
    algorithmFamily: 'Hybrid / NIST PQC (ML-KEM / ML-DSA / SLH-DSA / X25519)',
    primitive: 'kem',
    primitives: ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'X25519'],
    parameterSetIdentifier: 'ML-KEM-768 / ML-DSA-65',
    classicalSecurityLevel: 192,
    nistQuantumSecurityLevel: 3,
    quantumRisk: 'pqc_capable_or_hybrid',
    recommendedPqcTarget: 'Ensure FIPS 203/204 final parameter sets (mlkem768 / mldsa65) are selected',
    rationale: 'Cloudflare CIRCL provides NIST-standardized ML-KEM, ML-DSA, and SLH-DSA implementations.',
  },

  // ---- Maven (Java / JVM) ----
  {
    ecosystem: 'maven',
    match: 'bcprov-jdk15on',
    algorithmFamily: 'Bouncy Castle JCA (Legacy JDK15on — RSA / ECDSA / DH / AES)',
    primitive: 'pke',
    primitives: ['RSA', 'ECDSA', 'DH', 'X.509', 'AES'],
    parameterSetIdentifier: 'RSA-2048 / ECDSA-P256',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Upgrade to bcprov-jdk18on >= 1.79 with ML-DSA (FIPS 204) & ML-KEM (FIPS 203)',
    rationale: 'Legacy Bouncy Castle provider predating final NIST FIPS 203/204 PQC algorithms.',
  },
  {
    ecosystem: 'maven',
    match: 'bcprov-jdk18on',
    algorithmFamily: 'Bouncy Castle JCA (RSA / ECDSA / Ed25519 / PQC-Capable)',
    primitive: 'pke',
    primitives: ['RSA', 'ECDSA', 'Ed25519', 'ML-DSA', 'ML-KEM', 'AES'],
    parameterSetIdentifier: 'JCA-RSA / ECDSA (PQC upgrade path)',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Migrate JCA callers from RSA/ECDSA to ML-DSA (FIPS 204) & ML-KEM (FIPS 203) in BC >= 1.79',
    rationale: 'Primary JVM crypto provider; typically invoked for classical RSA/ECDSA/X.509 until callers switch to ML-DSA/ML-KEM.',
  },
  {
    ecosystem: 'maven',
    match: 'bcpkix-jdk15on',
    algorithmFamily: 'Bouncy Castle PKIX / X.509 / CMS (Legacy)',
    primitive: 'signature',
    primitives: ['X.509', 'CMS', 'RSA', 'ECDSA'],
    parameterSetIdentifier: 'X.509-RSA / ECDSA',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Upgrade to bcpkix-jdk18on with ML-DSA (FIPS 204) X.509 certificates',
    rationale: 'Classical X.509/CMS certificate builder on legacy jdk15on branch.',
  },
  {
    ecosystem: 'maven',
    match: 'bcpkix-jdk18on',
    algorithmFamily: 'Bouncy Castle PKIX / X.509 / CMS',
    primitive: 'signature',
    primitives: ['X.509', 'CMS', 'RSA', 'ECDSA'],
    parameterSetIdentifier: 'X.509-RSA / ECDSA',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) X.509 / CMS signing',
    rationale: 'Issues and verifies X.509 certificates and CMS envelopes; audit classical RSA/ECDSA templates.',
  },
  {
    ecosystem: 'maven',
    match: 'nimbus-jose-jwt',
    algorithmFamily: 'JOSE / JWS / JWE (RSA / ECDSA / EdDSA / ECDH-ES)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256', 'EdDSA', 'ECDH-ES'],
    parameterSetIdentifier: 'JOSE-RS256 / ES256',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) + ML-KEM (FIPS 203) JOSE profiles',
    rationale: 'Enterprise Java JWT/JOSE library using classical RSA/ECDSA/ECDH-ES asymmetric keys.',
  },
  {
    ecosystem: 'maven',
    match: 'jjwt',
    algorithmFamily: 'JWT Asymmetric Signing (RSA / ECDSA / EdDSA)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256', 'EdDSA'],
    parameterSetIdentifier: 'RS256 / ES256',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) hybrid signatures',
    rationale: 'Java JWT library relying on classical asymmetric signatures.',
  },
  {
    ecosystem: 'maven',
    match: 'jjwt-api',
    algorithmFamily: 'JWT Asymmetric Signing (RSA / ECDSA / EdDSA)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256', 'EdDSA'],
    parameterSetIdentifier: 'RS256 / ES256',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) hybrid signatures',
    rationale: 'Java JWT API relying on classical asymmetric signatures.',
  },
  {
    ecosystem: 'maven',
    match: 'jjwt-impl',
    algorithmFamily: 'JWT Asymmetric Signing (RSA / ECDSA / EdDSA)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256', 'EdDSA'],
    parameterSetIdentifier: 'RS256 / ES256',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) hybrid signatures',
    rationale: 'Java JWT implementation relying on classical asymmetric signatures.',
  },
  {
    ecosystem: 'maven',
    match: 'java-jwt',
    algorithmFamily: 'JWT Asymmetric Signing (RSA / ECDSA)',
    primitive: 'signature',
    primitives: ['RS256', 'ES256'],
    parameterSetIdentifier: 'RS256 / ES256',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'ML-DSA (FIPS 204) hybrid signatures',
    rationale: 'Auth0 Java JWT library relying on classical RSA/ECDSA algorithms.',
  },
  {
    ecosystem: 'maven',
    match: 'tink',
    algorithmFamily: 'Google Tink (ECDSA / Ed25519 / RSA / ECIES / AES-GCM)',
    primitive: 'pke',
    primitives: ['ECDSA', 'Ed25519', 'RSA', 'HPKE', 'AES-256-GCM'],
    parameterSetIdentifier: 'ECDSA-P256 / HPKE-X25519 / AES-256-GCM',
    classicalSecurityLevel: 128,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Tink ML-DSA (FIPS 204) & ML-KEM (FIPS 203) key templates + AES-256-GCM',
    rationale: 'Standard Tink asymmetric keysets (ECDSA/Ed25519/HPKE-X25519) require PQC keyset rotation.',
  },
  {
    ecosystem: 'maven',
    match: 'jsch',
    algorithmFamily: 'SSHv2 (RSA / ECDSA / Ed25519 / DH)',
    primitive: 'key-agree',
    primitives: ['SSH-KEX', 'RSA', 'ECDSA', 'DH'],
    parameterSetIdentifier: 'SSH-DH / ECDH / RSA',
    classicalSecurityLevel: 112,
    nistQuantumSecurityLevel: 0,
    quantumRisk: 'quantum_vulnerable_asymmetric',
    recommendedPqcTarget: 'Hybrid ML-KEM-768 (FIPS 203) SSH KEX (mlkem768x25519-sha256)',
    rationale: 'Java SSH2 client using classical DH/ECDH key exchange.',
  },
];

function normalizePackageIdentifier(comp               )   
               
               
                            
  {
  const ns = (comp.namespace ?? '').trim().toLowerCase();
  const name = comp.name.trim().toLowerCase();

  if (comp.ecosystem === 'pypi') {
    const norm = name.replace(/[-_.]+/g, '-');
    return { full: norm, bare: norm, strippedGoVersion: norm };
  }

  if (comp.ecosystem === 'npm') {
    const full = ns ? `${ns.startsWith('@') ? ns : `@${ns}`}/${name}` : name;
    return { full, bare: name, strippedGoVersion: full };
  }

  if (comp.ecosystem === 'golang') {
    const full = ns ? `${ns}/${name}` : name;
    const stripped = full.replace(/\/v\d+$/, '');
    return { full, bare: name, strippedGoVersion: stripped };
  }

  if (comp.ecosystem === 'maven') {
    const full = ns ? `${ns}:${name}` : name;
    return { full, bare: name, strippedGoVersion: full };
  }

  const full = ns ? `${ns}/${name}` : name;
  return { full, bare: name, strippedGoVersion: full };
}

function matchCryptoPackageRule(comp               )                           {
  const id = normalizePackageIdentifier(comp);

  for (const rule of CRYPTO_PACKAGE_RULES) {
    if (rule.ecosystem !== comp.ecosystem) continue;
    const target = rule.match.toLowerCase();

    if (rule.matchPrefix) {
      if (
        id.full === target ||
        id.full.startsWith(`${target}/`) ||
        id.strippedGoVersion === target ||
        id.strippedGoVersion.startsWith(`${target}/`)
      ) {
        return rule;
      }
      continue;
    }

    if (comp.ecosystem === 'maven') {
      if (id.bare === target || id.full === target) return rule;
      continue;
    }

    if (id.full === target || id.strippedGoVersion === target) {
      return rule;
    }
  }

  return null;
}

function slugifyRef(input        )         {
  return input
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
}

/**
 * Generates a spec-valid **Dependency-Level CycloneDX 1.6 CBOM** (`cryptoProperties`
 * + `type: "cryptographic-asset"`) from normalized `PurlComponent[]`.
 *
 * Explicitly flags `detectionBasis: "dependency_lockfile_heuristic"` throughout the
 * report and CycloneDX document metadata (NOT source-code AST/call-graph inspection).
 */
export function generateCycloneDxCbom(
  repoFullName        ,
  releaseTag        ,
  components                 ,
  options                      ,
)             {
  const normalized = deduplicateComponents(components);
  const baseSbom = generateCycloneDxSbom(repoFullName, releaseTag, normalized, options);

  const findings                = [];
  const cryptoComponents                       = [];
  const dependencies                        = [];
  const ecosystems = new Set                  ();

  const libraryComponents                       = baseSbom.components.map((comp) => ({
    ...comp,
    'bom-ref': `lib:${comp.purl ?? `${comp.name}@${comp.version ?? 'unknown'}`}`,
  }));

  for (const comp of normalized) {
    ecosystems.add(comp.ecosystem);
    const rule = matchCryptoPackageRule(comp);
    if (!rule) continue;

    const libRef = `lib:${comp.purl}`;
    const displayName =
      comp.namespace && comp.ecosystem !== 'maven'
        ? `${comp.namespace}/${comp.name}`
        : comp.namespace && comp.ecosystem === 'maven'
          ? `${comp.namespace}:${comp.name}`
          : comp.name;
    const cryptoRef = `crypto:${comp.purl}:${slugifyRef(rule.parameterSetIdentifier)}`;

    findings.push({
      purl: comp.purl,
      ecosystem: comp.ecosystem,
      packageName: displayName,
      packageVersion: comp.version,
      scope: comp.scope,
      sourceFile: comp.sourceFile,
      algorithmFamily: rule.algorithmFamily,
      primitives: [...rule.primitives],
      parameterSetIdentifier: rule.parameterSetIdentifier,
      classicalSecurityLevel: rule.classicalSecurityLevel,
      nistQuantumSecurityLevel: rule.nistQuantumSecurityLevel,
      quantumRisk: rule.quantumRisk,
      recommendedPqcTarget: rule.recommendedPqcTarget,
      detectionBasis: 'dependency_lockfile_heuristic',
      rationale: rule.rationale,
      bomRef: cryptoRef,
    });

    cryptoComponents.push({
      type: 'cryptographic-asset',
      'bom-ref': cryptoRef,
      name: `${rule.algorithmFamily} (${displayName})`,
      version: comp.version,
      description: `${rule.rationale} Recommended migration: ${rule.recommendedPqcTarget}.`,
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: rule.primitive,
          parameterSetIdentifier: rule.parameterSetIdentifier,
          ...(rule.curve ? { curve: rule.curve } : {}),
          executionEnvironment: 'software-plain-ram',
          classicalSecurityLevel: rule.classicalSecurityLevel,
          nistQuantumSecurityLevel: rule.nistQuantumSecurityLevel,
        },
      },
      properties: [
        { name: 'cra-switch:sourcePurl', value: comp.purl },
        { name: 'cra-switch:ecosystem', value: comp.ecosystem },
        { name: 'cra-switch:algorithmFamily', value: rule.algorithmFamily },
        { name: 'cra-switch:quantumRisk', value: rule.quantumRisk },
        { name: 'cra-switch:recommendedPqcTarget', value: rule.recommendedPqcTarget },
        { name: 'cra-switch:detectionBasis', value: 'dependency_lockfile_heuristic' },
      ],
    });

    dependencies.push({
      ref: libRef,
      dependsOn: [cryptoRef],
    });
  }

  const riskOrder                                  = {
    legacy_broken_primitive: 0,
    quantum_vulnerable_asymmetric: 1,
    quantum_weakened_symmetric: 2,
    pqc_capable_or_hybrid: 3,
  };
  findings.sort((a, b) => {
    const diff = riskOrder[a.quantumRisk] - riskOrder[b.quantumRisk];
    return diff !== 0 ? diff : a.purl.localeCompare(b.purl);
  });

  const summary              = {
    totalComponentsScanned: normalized.length,
    cryptoDependenciesFound: findings.length,
    quantumVulnerableAsymmetric: findings.filter(
      (f) => f.quantumRisk === 'quantum_vulnerable_asymmetric',
    ).length,
    quantumWeakenedSymmetric: findings.filter(
      (f) => f.quantumRisk === 'quantum_weakened_symmetric',
    ).length,
    legacyBrokenPrimitives: findings.filter(
      (f) => f.quantumRisk === 'legacy_broken_primitive',
    ).length,
    pqcCapableDependencies: findings.filter(
      (f) => f.quantumRisk === 'pqc_capable_or_hybrid',
    ).length,
    detectionBasis: 'dependency_lockfile_heuristic',
    ecosystemsScanned: Array.from(ecosystems).sort(),
  };

  const bom = {
    ...baseSbom,
    metadata: {
      ...baseSbom.metadata,
      properties: [
        { name: 'cra-switch:bomKind', value: 'dependency-level-cbom' },
        { name: 'cra-switch:detectionBasis', value: 'dependency_lockfile_heuristic' },
        { name: 'cra-switch:cbomScope', value: 'lockfile_manifest_package_analysis_not_ast' },
        { name: 'cra-switch:disclaimer', value: CBOM_SCOPE_DISCLAIMER },
      ],
    },
    components: [...libraryComponents, ...cryptoComponents],
    ...(dependencies.length > 0 ? { dependencies } : {}),
  };

  return {
    scopeDisclaimer: CBOM_SCOPE_DISCLAIMER,
    detectionBasis: 'dependency_lockfile_heuristic',
    summary,
    findings,
    bom,
  };
}
