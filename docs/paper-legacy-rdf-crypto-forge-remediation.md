# Legacy RDF cryptographic dependency candidate

Exact delivery scans identify 16 high-severity matches for node-forge 0.10.0. Registry metadata artifact 16416597068 (workflow 48570179124) supplies the exact npm tarball, SHA-512 integrity and engine range for 1.4.1. Both locks use that release with explicit resolution/override. The previous consumers are the three vc-js legacy crypto-ld, jsonld-signatures and rdf-canonize dependencies. No unrelated signing package upgrade is intended. Major-version compatibility requires actual npm/Yarn installation, legacy RSA sign/verify and tamper rejection, RDF canonicalization, fresh scan. No deployment or release threshold change.

Dec 31 2026: the image scan reports five high-severity advisories against 1.4.1 (GHSA-4f2g-8g52-xpr2, GHSA-6pgf-8pq2-6hv6, GHSA-fmgx-xj44-xhxr, GHSA-hvfg-x766-5wj9, GHSA-q5xr-2c22-5qfr), fixed in 1.4.5 and 1.4.6. Both locks and the resolution/override now use 1.4.6 from the npm registry, and `candidates/legacy-rdf-crypto-compatibility.cjs` checks that version with the same RSA sign/verify, tamper rejection and canonicalization tests.

Later on Dec 31 2026 the scan reported GHSA-9qhm-wq3j-j774 against 1.4.6, fixed only from 1.5.0. The pin moved to 1.7.0, the newest release; a comparison of the published code shows no exported function removed or added between 1.4.6 and 1.7.0.
