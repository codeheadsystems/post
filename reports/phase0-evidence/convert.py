# SPDX-FileCopyrightText: 2026 The post authors
# SPDX-License-Identifier: MIT
"""Convert the upstream JSON vectors into the line formats the Java harnesses read.

Usage: python3 -I convert.py <vector-dir> <out-dir>
"""
import json
import os
import sys

src, out = sys.argv[1], sys.argv[2]
P = lambda name: os.path.join(src, name)
O = lambda name: os.path.join(out, name)
z = lambda x: x if x else '-'


def hpke(json_name, out_name, modes):
    with open(O(out_name), 'w') as f:
        for t in json.load(open(P(json_name))):
            if t['mode'] not in modes or t['kdf_id'] not in (1, 2, 3):
                continue  # Bouncy Castle 1.87 implements only the HKDF KDFs
            f.write("VEC %d %d %d %d\n" % (t['mode'], t['kem_id'], t['kdf_id'], t['aead_id']))
            for k in ('info', 'ikmE', 'ikmR', 'skRm', 'pkRm', 'enc', 'shared_secret', 'key', 'base_nonce', 'exporter_secret'):
                f.write("%s %s\n" % (k, z(t.get(k))))
            f.write("psk %s\npsk_id %s\n" % (z(t.get('psk')), z(t.get('psk_id'))))
            bn = int(t['base_nonce'], 16) if t['base_nonce'] else 0
            for e in t.get('encryptions', []):
                f.write("ENC %d %s %s %s\n" % (int(e['nonce'], 16) ^ bn, z(e['aad']), z(e['pt']), e['ct']))
            for e in t.get('exports', []):
                f.write("EXP %s %d %s\n" % (z(e['exporter_context']), e['L'], e['exported_value']))
            f.write("END\n")


hpke('hpke-pq-test-vectors.json', 'pq.txt', {0, 1})
hpke('rfc9180-test-vectors.json', 'rfc9180-psk.txt', {1})

with open(O('pskx.txt'), 'w') as f:
    for t in json.load(open(P('hpke-pq-test-vectors.json'))):
        if t['kem_id'] in (66, 81) and t['kdf_id'] == 2 and t['aead_id'] == 2:
            e, x = t['encryptions'][0], t['exports'][0]
            f.write("%d %s %s %s %s %s %s\n" % (t['kem_id'], t['pkRm'], t['info'], t['ikmE'], e['aad'], e['pt'], x['exporter_context']))

with open(O('mldsa87.txt'), 'w') as f:
    for g in json.load(open(P('ML-DSA-keyGen-FIPS204.json')))['testGroups']:
        if g['parameterSet'] == 'ML-DSA-87':
            for t in g['tests']:
                f.write("KEYGEN %s %s %s\n" % (t['seed'], t['pk'], t['sk']))
    for g in json.load(open(P('ML-DSA-sigGen-FIPS204.json')))['testGroups']:
        if g['parameterSet'] == 'ML-DSA-87' and g['signatureInterface'] == 'external' and g['preHash'] == 'pure':
            for t in g['tests']:
                f.write("SIGGEN %s %s %s %s %s\n" % (z(t.get('rnd')), t['sk'], z(t['message']), z(t['context']), t['signature']))
    for g in json.load(open(P('ML-DSA-sigVer-FIPS204.json')))['testGroups']:
        if g['parameterSet'] == 'ML-DSA-87' and g['signatureInterface'] == 'external' and g['preHash'] == 'pure':
            for t in g['tests']:
                f.write("SIGVER %d %s %s %s %s\n" % (1 if t['testPassed'] else 0, t['pk'], z(t['message']), z(t['context']), t['signature']))

with open(O('sym.txt'), 'w') as f:
    for g in json.load(open(P('hkdf_sha384_test.json')))['testGroups']:
        for t in g['tests']:
            f.write("HKDF %s %s %s %s %d %s\n" % (t['result'], z(t['ikm']), z(t['salt']), z(t['info']), t['size'], z(t['okm'])))
    for g in json.load(open(P('hmac_sha384_test.json')))['testGroups']:
        for t in g['tests']:
            f.write("HMAC %s %d %s %s %s\n" % (t['result'], g['tagSize'], z(t['key']), z(t['msg']), z(t['tag'])))
    for g in json.load(open(P('aes_gcm_test.json')))['testGroups']:
        if g['keySize'] == 256 and g['ivSize'] == 96 and g['tagSize'] == 128:
            for t in g['tests']:
                f.write("GCM %s %s %s %s %s %s %s\n" % (t['result'], t['key'], t['iv'], z(t['aad']), z(t['msg']), z(t['ct']), t['tag']))
