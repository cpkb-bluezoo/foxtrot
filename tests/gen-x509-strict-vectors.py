#!/usr/bin/env python3
# Copyright (C) 2026 Chris Burdess <dog@gnu.org>
#
# This file is part of foxtrot.
#
# foxtrot is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# foxtrot is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public
# License along with this program.  If not, see
# <https://www.gnu.org/licenses/>.

# Generate tests/vectors-x509-strict.h: chains on which X.509 libraries are
# known to differ.  x509.h promises the same answer from each, so test-x509.c
# holds every backend to these.
#
# Usage: python3 gen-x509-strict-vectors.py > vectors-x509-strict.h
from vecnotice import NOTICE
import datetime, os, struct, subprocess, tempfile, types, warnings
warnings.simplefilter('ignore')
from cryptography import x509
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID as EKU, ObjectIdentifier as OID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

def D(y, m=1): return datetime.datetime(y, m, 1, tzinfo=datetime.timezone.utc)
def ec_key(curve=ec.SECP256R1): return ec.generate_private_key(curve())
def rsa_key(): return rsa.generate_private_key(65537, 2048)
def nm(x):
    if isinstance(x, x509.Name): return x
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, x)])
def usage(sign=False, ca=False):
    return x509.KeyUsage(sign, False, False, False, False, ca, ca, False, False)
serial = [2000]
def make(sub, k, iss, ik, ca=True, pathlen=None, eku=None, ext=(), start=D(2020), end=D(2099)):
    serial[0] += 1
    b = (x509.CertificateBuilder().subject_name(nm(sub)).issuer_name(nm(iss)).public_key(k.public_key())
         .serial_number(serial[0]).not_valid_before(start).not_valid_after(end)
         .add_extension(x509.BasicConstraints(ca=ca, path_length=pathlen), critical=True)
         .add_extension(usage(sign=not ca, ca=ca), critical=True))
    if not ca:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName('host.example.org')]), critical=False)
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    for e in ext:
        b = b.add_extension(e, critical=True)
    return b.sign(ik, hashes.SHA256())
def der(c): return c.public_bytes(serialization.Encoding.DER)

# Signatures the cryptography package will not make: splice them in.
def tlv(b, i=0):
    n, j = b[i + 1], i + 2
    if n & 0x80:
        k = n & 0x7f
        n = int.from_bytes(b[j:j + k], 'big'); j += k
    return j, j + n
def parts(b):
    j, end = tlv(b)
    out_ = []
    while j < end:
        _, e = tlv(b, j)
        out_.append(b[j:e]); j = e
    return out_
def wrap(tag, body):
    n = len(body)
    if n < 128: return bytes([tag, n]) + body
    l = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([tag, 0x80 | len(l)]) + l + body
def resign(cert, ik, args):
    """CERT signed by IK as OpenSSL signs with ARGS."""
    keyfile = os.path.join(tempfile.mkdtemp(), 'k.pem')
    open(keyfile, 'wb').write(ik.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    def run(a, data=None):
        r = subprocess.run(['openssl'] + a, input=data, capture_output=True)
        if r.returncode: raise RuntimeError(r.stderr.decode())
        return r.stdout
    model = run(['req', '-x509', '-new', '-key', keyfile, '-subj', '/CN=t', '-outform', 'DER'] + args)
    alg = parts(model)[1]
    tbs = parts(parts(der(cert))[0])
    tbs[2] = alg
    tbs = wrap(0x30, b''.join(tbs))
    sig = run(['dgst'] + args + ['-sign', keyfile], tbs)
    return x509.load_der_x509_certificate(wrap(0x30, tbs + alg + wrap(3, b'\0' + sig)))

def s(b): return struct.pack('>I', len(b)) + b
def blob(chain, responses=()):
    k = chain[0].public_key()
    t = 'x509v3-rsa2048-sha256' if isinstance(k, rsa.RSAPublicKey) else 'x509v3-ecdsa-sha2-nistp256'
    b = s(t.encode()) + struct.pack('>I', len(chain))
    for c in chain: b += s(der(c))
    b += struct.pack('>I', len(responses))
    for r in responses: b += s(r)
    return b
def emit(name, data):
    data = data.hex()
    print('static const char *const vec_xs_%s =' % name)
    for i in range(0, len(data), 100):
        print('  "%s"%s' % (data[i:i+100], ';' if i + 100 >= len(data) else ''))

rk, ik, lk = ec_key(), ec_key(), ec_key()
root = make('Root', rk, 'Root', rk)
inter = make('Inter', ik, 'Root', rk)
leaf = make('host', lk, 'Inter', ik, ca=False)

print(NOTICE)
emit('root', der(root))
emit('plain', blob([leaf, inter]))

# RSA-PSS: sound parameters, and ones that are not.
rrk, rik = rsa_key(), rsa_key()
rroot = make('RSA Root', rrk, 'RSA Root', rrk)
rinter = make('RSA Inter', rik, 'RSA Root', rrk)
rleaf = make('host', lk, 'RSA Inter', rik, ca=False)
def pss(md, salt):
    return ['-' + md, '-sigopt', 'rsa_padding_mode:pss', '-sigopt', 'rsa_pss_saltlen:' + salt]
emit('rsa_root', der(rroot))
emit('pss', blob([resign(rleaf, rik, pss('sha256', '-1')), rinter]))
emit('pss_sha1', blob([resign(rleaf, rik, pss('sha1', '-1')), rinter]))
emit('pss_salt0', blob([resign(rleaf, rik, pss('sha256', '0')), rinter]))

# An intermediate with a key on a curve that is not one of NIST's.
kk = ec_key(ec.SECP256K1)
emit('k1', blob([make('host', lk, 'Inter', kk, ca=False), make('Inter', kk, 'Root', rk)]))

# Limits set by the anchor and by an intermediate.
emit('root_pathlen0', der(make('Root', rk, 'Root', rk, pathlen=0)))
emit('policy_constraints', blob([leaf, make('Inter', ik, 'Root', rk, ext=[x509.PolicyConstraints(0, None)])]))
emit('name_excluded', blob([leaf, make('Inter', ik, 'Root', rk,
     ext=[x509.NameConstraints(None, [x509.DNSName('example.org')])])]))

# Constraints on the anchor that allow the end certificate's name, which the
# intermediate's common name would not satisfy, and ones that forbid it.  The
# last has the anchor's key and name, and is out of date.
def constrained(permitted, excluded):
    return make('Root', rk, 'Root', rk, ext=[x509.NameConstraints(permitted, excluded)])
permit = constrained([x509.DNSName('example.org')], None)
emit('root_permits', der(permit))
emit('with_root_permits', blob([leaf, inter, permit]))
emit('root_excludes', der(constrained(None, [x509.DNSName('example.org')])))
emit('root_expired', der(make('Root', rk, 'Root', rk, start=D(2010), end=D(2011))))

# A certificate sent twice does not spoil a chain.
emit('inter_twice', blob([leaf, inter, inter]))

# An anchor's own extended key usage says nothing about the chain.
emit('root_tls_only', der(make('Root', rk, 'Root', rk, eku=[EKU.SERVER_AUTH])))

# A CA and the one it replaced, with the same name and no key identifiers.
oldk = ec_key()
emit('old_root', der(make('Root', oldk, 'Root', oldk)))

# An end certificate that signed itself, to be trusted as it is.
own = make('host', lk, 'host', lk, ca=False)
emit('own', der(own))
emit('own_blob', blob([own]))

# Revocation lists that list the end certificate and are out of date by any
# clock that could run the test: one long expired and one from the future.
def crl(signer, last, next_):
    entry = (x509.RevokedCertificateBuilder().serial_number(leaf.serial_number)
             .revocation_date(D(2011)).build())
    return (x509.CertificateRevocationListBuilder().issuer_name(nm('Inter'))
            .last_update(last).next_update(next_).add_revoked_certificate(entry)
            .sign(signer, hashes.SHA256())).public_bytes(serialization.Encoding.DER)
emit('inter', der(inter))
emit('crl_expired', crl(ik, D(2011), D(2012)))
emit('crl_future', crl(ik, D(2090), D(2099)))
emit('crl_expired_forged', crl(lk, D(2011), D(2012)))

# A delegated OCSP responder with a critical extension nobody knows.
dk = ec_key()
unknown = x509.UnrecognizedExtension(OID('1.3.6.1.4.1.99999.1'), b'\x05\x00')
resp_cert = make('Responder', dk, 'Inter', ik, ca=False, eku=[EKU.OCSP_SIGNING], ext=[unknown])
resp = (ocsp.OCSPResponseBuilder()
        .add_response(cert=leaf, issuer=inter, algorithm=hashes.SHA1(), cert_status=ocsp.OCSPCertStatus.GOOD,
                      this_update=D(2023, 11), next_update=D(2099), revocation_time=None, revocation_reason=None)
        .responder_id(ocsp.OCSPResponderEncoding.HASH, resp_cert).certificates([resp_cert])
        .sign(dk, hashes.SHA256()))
emit('ocsp_crit', blob([leaf, inter], [der(resp)]))

# Delegated responders, one with a key that is strong enough and two that are
# not, each naming itself by its key and by its name.
def delegate(k):
    c = make('Responder', k, 'Inter', ik, ca=False, eku=[EKU.OCSP_SIGNING])
    def says(by):
        r = (ocsp.OCSPResponseBuilder()
             .add_response(cert=leaf, issuer=inter, algorithm=hashes.SHA1(),
                           cert_status=ocsp.OCSPCertStatus.GOOD, this_update=D(2023, 11),
                           next_update=D(2099), revocation_time=None, revocation_reason=None)
             .responder_id(by, c).certificates([c]).sign(k, hashes.SHA256()))
        return blob([leaf, inter], [der(r)])
    return says
for n, k in (('rsa2048', rsa_key()), ('rsa1024', rsa.generate_private_key(65537, 1024)),
             ('p192', ec_key(ec.SECP192R1))):
    says = delegate(k)
    emit('ocsp_%s' % n, says(ocsp.OCSPResponderEncoding.HASH))
    emit('ocsp_%s_name' % n, says(ocsp.OCSPResponderEncoding.NAME))

# A subject with attributes libraries write in their own ways.
sub = x509.Name([x509.NameAttribute(o, v) for o, v in (
    (NameOID.ORGANIZATION_NAME, 'a, b'), (OID('2.5.4.13'), 'd'), (OID('2.5.4.20'), '1'),
    (NameOID.GIVEN_NAME, 'G'), (NameOID.SURNAME, 'S'), (NameOID.EMAIL_ADDRESS, 'e@x'))])
emit('subject', blob([make(sub, lk, 'Inter', ik, ca=False), inter]))

# A name that would add a line to a log and send a terminal commands: C0, DEL
# and a C1 control, with a letter outside ASCII that is to be left alone.
evil = 'a\nb\x1b[2J\x7f\x9b\xe9'
emit('subject_controls', blob([make(evil, lk, 'Inter', ik, ca=False), inter]))

# Alternative names with control characters, and one that is not UTF-8, among
# names that are fine.  Written by hand, as the package will not make some.
def dns(b): return wrap(0x82, b)
def email(b): return wrap(0x81, b)
def uri(b): return wrap(0x86, b)
def upn(text):
    oid = bytes.fromhex('060a2b060104018237140203')
    return wrap(0xa0, oid + wrap(0xa0, wrap(0x0c, text.encode())))
names = [dns(b'a\nb.example.org'), dns(b'ok.example.org'), email(b'a\x1bb@x'), uri(b'x:\x7f'),
         upn('a\x9bb@x'), upn('\xe9@x'), dns(b'a\x9bb'), email(b'\r\n@x'),
         wrap(0x87, bytes([192, 0, 2, 10])), dns(b'last.example.org')]
serial[0] += 1
odd = (x509.CertificateBuilder().subject_name(nm('odd')).issuer_name(nm('Inter')).public_key(lk.public_key())
       .serial_number(serial[0]).not_valid_before(D(2020)).not_valid_after(D(2099))
       .add_extension(x509.UnrecognizedExtension(OID('2.5.29.17'), wrap(0x30, b''.join(names))), critical=False)
       .sign(ik, hashes.SHA256()))
emit('san_controls', blob([odd, inter]))

# Large RSA end certificates.  One has a real key, to sign with; the others
# only a modulus of the size wanted, which is all that reading a chain and
# checking who signed it looks at: the largest a key may have, and one byte
# more.  Too long for string literals, so they are arrays of bytes.
def emit_bytes(name, data):
    print('static const uint8_t vec_xs_%s[] = {' % name)
    for i in range(0, len(data), 16):
        print('  %s,' % ', '.join('0x%02x' % c for c in data[i:i+16]))
    print('};')
def big_leaf(k):
    return make('big', k, 'Inter', ik, ca=False)
big = rsa.generate_private_key(65537, 8192)
bleaf = big_leaf(big)
emit_bytes('rsa8192', blob([bleaf, inter]))
emit_bytes('rsa8192_cert', der(bleaf))
emit_bytes('rsa8192_private', big.private_bytes(serialization.Encoding.PEM,
           serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
for bits in (16384, 16392):
    n = int.from_bytes(os.urandom(bits // 8), 'big') | (1 << (bits - 1)) | 1
    pub = rsa.RSAPublicNumbers(65537, n).public_key()
    emit_bytes('rsa%d' % bits, blob([big_leaf(types.SimpleNamespace(public_key=lambda: pub)), inter]))
