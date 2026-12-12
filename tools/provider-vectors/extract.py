# SPDX-FileCopyrightText: 2026 The post authors
# SPDX-License-Identifier: MIT
"""Extract the provider conformance subsets (ADR 0022) from upstream vectors.

Usage:
  python3 -I extract.py <upstream-dir> <rust-psk.txt> <output-dir>

<upstream-dir> holds the files that reports/phase0-evidence/run.sh downloads
and checks by SHA-256; <rust-psk.txt> is that run's PSK cross-check output
(the values Bouncy Castle, Rust hpke and hpke-rs agreed on).
"""
import json
import os
import sys

src, psk_file, out = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(out, exist_ok=True)


def load(name):
    with open(os.path.join(src, name)) as f:
        return json.load(f)


def save(name, obj):
    with open(os.path.join(out, name), 'w') as f:
        json.dump(obj, f, indent=1, sort_keys=False)
        f.write('\n')


# draft-ietf-hpke-pq-05: the three KEM/KDF/AEAD combinations post uses.
pq = [t for t in load('hpke-pq-test-vectors.json')
      if (t['kem_id'], t['kdf_id'], t['aead_id']) in ((66, 2, 2), (81, 2, 2), (80, 1, 1))]
save('hpke-pq-05.json', {'source': 'hpkewg/hpke-pq@11b5b954 test-vectors.json', 'vectors': pq})

# RFC 9180 PSK mode: every mode-1 vector with an AEAD, the first three encryptions.
keep = ('mode', 'kem_id', 'kdf_id', 'aead_id', 'info', 'ikmR', 'pkRm', 'enc', 'psk', 'psk_id',
        'shared_secret', 'key', 'base_nonce', 'exporter_secret')
psk = []
for t in load('rfc9180-test-vectors.json'):
    if t['mode'] != 1 or t['aead_id'] == 0xFFFF:
        continue
    v = {k: t[k] for k in keep}
    v['encryptions'] = t['encryptions'][:3]
    v['exports'] = t['exports']
    psk.append(v)
save('rfc9180-psk.json', {'source': 'cfrg/draft-irtf-cfrg-hpke@5f503c56 test-vectors.json (mode 1)', 'vectors': psk})

# PSK mode for post's KEMs: agreed by Bouncy Castle 1.87, Rust hpke 0.15.2 and hpke-rs 0.8.1.
agreed = {}
with open(psk_file) as f:
    for line in f:
        _, kem, enc16, ct, exp = line.split()
        agreed[int(kem)] = (enc16, ct, exp)
cross = []
for t in pq:
    if t['kem_id'] not in agreed:
        continue
    enc16, ct, exp = agreed[t['kem_id']]
    if not t['enc'].startswith(enc16):
        raise SystemExit('enc mismatch for KEM %d' % t['kem_id'])
    cross.append({
        'kem_id': t['kem_id'], 'kdf_id': 2, 'aead_id': 2, 'mode': 1,
        'pkRm': t['pkRm'], 'skRm': t['skRm'], 'info': t['info'], 'ikmE': t['ikmE'],
        'psk': '5a' * 32, 'psk_id': b'psk-id-cross-check'.hex(),
        'enc': t['enc'],
        'aad': t['encryptions'][0]['aad'], 'pt': t['encryptions'][0]['pt'], 'ct': ct,
        'exporter_context': t['exports'][0]['exporter_context'], 'L': 32, 'exported_value': exp,
    })
save('hpke-psk-cross-check.json', {
    'source': 'reports/phase0-evidence: Bouncy Castle 1.87 == Rust hpke 0.15.2 == hpke-rs 0.8.1',
    'vectors': cross})

# NIST ACVP ML-DSA-87, pure external interface.
kg, sg, sv = [], [], []
for g in load('ML-DSA-keyGen-FIPS204.json')['testGroups']:
    if g['parameterSet'] == 'ML-DSA-87':
        kg += [{'seed': t['seed'], 'pk': t['pk'], 'sk': t['sk']} for t in g['tests'][:3]]
for g in load('ML-DSA-sigGen-FIPS204.json')['testGroups']:
    if g['parameterSet'] == 'ML-DSA-87' and g['signatureInterface'] == 'external' and g['preHash'] == 'pure':
        for t in g['tests'][:3]:
            sg.append({'deterministic': g['deterministic'], 'rnd': t.get('rnd'), 'sk': t['sk'],
                       'message': t['message'], 'context': t['context'], 'signature': t['signature']})
for g in load('ML-DSA-sigVer-FIPS204.json')['testGroups']:
    if g['parameterSet'] == 'ML-DSA-87' and g['signatureInterface'] == 'external' and g['preHash'] == 'pure':
        for t in g['tests'][:6]:
            sv.append({'testPassed': t['testPassed'], 'pk': t['pk'], 'message': t['message'],
                       'context': t['context'], 'signature': t['signature']})
save('mldsa87-acvp.json', {'source': 'usnistgov/ACVP-Server@c719d09b ML-DSA-{keyGen,sigGen,sigVer}-FIPS204',
                           'keyGen': kg, 'sigGen': sg, 'sigVer': sv})

# NIST ACVP SLH-DSA-SHAKE-256s, pure external interface (trial T1, ADR 0059).
# Bouncy Castle 1.87's own tests cover only the internal interface.
kg, sg, sv = [], [], []
for g in load('SLH-DSA-keyGen-FIPS205.json')['testGroups']:
    if g['parameterSet'] == 'SLH-DSA-SHAKE-256s':
        kg += [{'skSeed': t['skSeed'], 'skPrf': t['skPrf'], 'pkSeed': t['pkSeed'], 'pk': t['pk'], 'sk': t['sk']}
               for t in g['tests'][:3]]
for g in load('SLH-DSA-sigGen-FIPS205.json')['testGroups']:
    if g['parameterSet'] == 'SLH-DSA-SHAKE-256s' and g['signatureInterface'] == 'external' and g['preHash'] == 'pure':
        for t in g['tests'][:3]:
            sg.append({'deterministic': g['deterministic'], 'additionalRandomness': t.get('additionalRandomness'),
                       'sk': t['sk'], 'message': t['message'], 'context': t['context'], 'signature': t['signature']})
for g in load('SLH-DSA-sigVer-FIPS205.json')['testGroups']:
    if g['parameterSet'] == 'SLH-DSA-SHAKE-256s' and g['signatureInterface'] == 'external' and g['preHash'] == 'pure':
        for i, t in enumerate(g['tests']):
            if i < 8 or t['testPassed']:
                sv.append({'testPassed': t['testPassed'], 'reason': t['reason'], 'pk': t['pk'],
                           'message': t['message'], 'context': t['context'], 'signature': t['signature']})
save('slhdsa-shake-256s-acvp.json', {'source': 'usnistgov/ACVP-Server@c719d09b SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205',
                                     'keyGen': kg, 'sigGen': sg, 'sigVer': sv})

# Wycheproof.
def wp(name, flt=lambda g: True):
    tests = []
    for g in load(name)['testGroups']:
        if flt(g):
            for t in g['tests']:
                t = dict(t)
                t.pop('comment', None)
                t.pop('flags', None)
                if 'tagSize' in g:
                    t['tagSize'] = g['tagSize']
                tests.append(t)
    return tests

save('wycheproof-hkdf-sha384.json', {'source': 'C2SP/wycheproof@e0df04e0 hkdf_sha384_test.json',
                                     'tests': wp('hkdf_sha384_test.json')})
save('wycheproof-hmac-sha384.json', {'source': 'C2SP/wycheproof@e0df04e0 hmac_sha384_test.json',
                                     'tests': wp('hmac_sha384_test.json')})
save('wycheproof-aes-256-gcm.json', {'source': 'C2SP/wycheproof@e0df04e0 aes_gcm_test.json (256-bit key, 96-bit IV, 128-bit tag)',
                                     'tests': wp('aes_gcm_test.json',
                                                 lambda g: g['keySize'] == 256 and g['ivSize'] == 96 and g['tagSize'] == 128)})
print('ok')
