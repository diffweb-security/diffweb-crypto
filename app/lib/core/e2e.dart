// DiffWeb end-to-end encryption in Dart. Must match assets/e2e.js on the website byte for byte:
// ECDH P-256, HKDF-SHA256, AES-256-GCM (16-byte tag appended), base64url without padding.
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

final _rnd = Random.secure();

Uint8List randBytes(int n) => Uint8List.fromList(List<int>.generate(n, (_) => _rnd.nextInt(256)));

String b64u(List<int> b) => base64Url.encode(b).replaceAll('=', '');

Uint8List unb64u(String s) {
  var t = s.replaceAll('-', '+').replaceAll('_', '/');
  while (t.length % 4 != 0) {
    t += '=';
  }
  return base64.decode(t);
}

Uint8List cat(List<List<int>> parts) {
  final b = BytesBuilder(copy: false);
  for (final p in parts) {
    b.add(p);
  }
  return b.toBytes();
}

Uint8List hkdf(List<int> ikm, String salt, String info, [int len = 32]) {
  final d = HKDFKeyDerivator(SHA256Digest())..init(HkdfParameters(Uint8List.fromList(ikm), len, Uint8List.fromList(utf8.encode(salt)), Uint8List.fromList(utf8.encode(info))));
  final out = Uint8List(len);
  d.deriveKey(null, 0, out, 0);
  return out;
}

String hmacB64(List<int> key, String msg) {
  final h = HMac(SHA256Digest(), 64)..init(KeyParameter(Uint8List.fromList(key)));
  return b64u(h.process(Uint8List.fromList(utf8.encode(msg))));
}

Uint8List sha256(List<int> b) => SHA256Digest().process(Uint8List.fromList(b));

/// AES-256-GCM. Returns (iv, ciphertext+tag).
(Uint8List, Uint8List) gcmEnc(List<int> key, List<int> pt, String aad) {
  final iv = randBytes(12);
  final c = GCMBlockCipher(AESEngine())..init(true, AEADParameters(KeyParameter(Uint8List.fromList(key)), 128, iv, Uint8List.fromList(utf8.encode(aad))));
  return (iv, c.process(Uint8List.fromList(pt)));
}

/// Throws if the tag does not match.
Uint8List gcmDec(List<int> key, List<int> iv, List<int> ct, String aad) {
  final c = GCMBlockCipher(AESEngine())..init(false, AEADParameters(KeyParameter(Uint8List.fromList(key)), 128, Uint8List.fromList(iv), Uint8List.fromList(utf8.encode(aad))));
  return c.process(Uint8List.fromList(ct));
}

final _curve = ECCurve_secp256r1();

Uint8List _int32(BigInt v) {
  final out = Uint8List(32);
  var x = v;
  for (var i = 31; i >= 0; i--) {
    out[i] = (x & BigInt.from(0xff)).toInt();
    x = x >> 8;
  }
  return out;
}

BigInt _toInt(List<int> b) => b.fold(BigInt.zero, (a, x) => (a << 8) | BigInt.from(x));

/// A device key pair. [d] is the private scalar (base64url, as in the website's JWK "d"),
/// [pub] the raw uncompressed public key 0x04|x|y (base64url).
class KeyPair {
  KeyPair(this.d, this.pub);
  final String d;
  final String pub;

  static KeyPair generate() {
    while (true) {
      final d = _toInt(randBytes(32));
      if (d == BigInt.zero || d >= _curve.n) continue;
      final q = (_curve.G * d)!;
      final pub = cat([[4], _int32(q.x!.toBigInteger()!), _int32(q.y!.toBigInteger()!)]);
      return KeyPair(b64u(_int32(d)), b64u(pub));
    }
  }

  Map<String, dynamic> toJson() => {'d': d, 'pub': pub};
  static KeyPair fromJson(Map<String, dynamic> j) => KeyPair(j['d'] as String, j['pub'] as String);
}

final _p256p = BigInt.parse('FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF', radix: 16);
final _p256b = BigInt.parse('5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B', radix: 16);

/// True for an uncompressed P-256 point (04 | x | y) that really lies on the curve: y² = x³ − 3x + b (mod p).
/// The browser's WebCrypto checks this itself; the Dart library does not promise to, and a point off the curve
/// could be used to learn bits of a private key (invalid-curve attack).
bool _onP256(List<int> raw) {
  if (raw.length != 65 || raw[0] != 4) return false;
  final x = _toInt(Uint8List.fromList(raw.sublist(1, 33))), y = _toInt(Uint8List.fromList(raw.sublist(33, 65)));
  if (x >= _p256p || y >= _p256p) return false;
  final rhs = (x * x * x - BigInt.from(3) * x + _p256b) % _p256p;
  return (y * y) % _p256p == rhs;
}

/// ECDH P-256: the 32-byte x coordinate of d*Q (what WebCrypto deriveBits(256) returns).
Uint8List ecdh(String dB64, List<int> pubRaw) {
  if (!_onP256(pubRaw)) throw StateError('bad key'); // security review 7 Dec 2026: never multiply our private key with a point that is not on the curve
  final q = _curve.curve.decodePoint(pubRaw)!;
  final s = (q * _toInt(unb64u(dB64)))!;
  if (s.isInfinity) throw StateError('bad key');
  return _int32(s.x!.toBigInteger()!);
}

/// Wraps a key for one device public key: ephemeral ECDH + HKDF("dw-wrap-v1", ctx) + AES-GCM(aad=ctx).
/// Output: ephemeralPub(65) | iv(12) | ct.
String wrapFor(String pubB64, List<int> rawKey, String ctx) {
  final eph = KeyPair.generate();
  final wk = hkdf(ecdh(eph.d, unb64u(pubB64)), 'dw-wrap-v1', ctx);
  final (iv, ct) = gcmEnc(wk, rawKey, ctx);
  return b64u(cat([unb64u(eph.pub), iv, ct]));
}

Uint8List unwrap(KeyPair dev, String wrapped, String ctx) {
  final b = unb64u(wrapped);
  final wk = hkdf(ecdh(dev.d, b.sublist(0, 65)), 'dw-wrap-v1', ctx);
  return gcmDec(wk, b.sublist(65, 77), b.sublist(77), ctx);
}

/// Opens an anonymous inbox message. Returns (text, messageKey b64) or null.
(String, String)? inboxOpen(KeyPair dev, int deviceId, int uid, Map<String, dynamic> msg) {
  final w = msg['w'];
  if (w is! String || w.isEmpty) return null;
  try {
    final mk = unwrap(dev, w, 'ik|$uid|$deviceId');
    final b = unb64u(msg['ct'] as String);
    final pt = gcmDec(mk, b.sublist(0, 12), b.sublist(12), 'dwi1|$uid');
    final o = jsonDecode(utf8.decode(pt));
    final t = o is Map ? o['t'] : null;
    return t is String ? (t, b64u(mk)) : null;
  } catch (_) {
    return null;
  }
}

/// Seals an anonymous message for every device of an inbox owner (used by tests; the app owner never sends to itself).
Map<String, dynamic> inboxSeal(int uid, List<Map<String, dynamic>> devices, String text) {
  final mk = randBytes(32);
  final (iv, ct) = gcmEnc(mk, utf8.encode(jsonEncode({'t': text})), 'dwi1|$uid');
  final wraps = <String, String>{};
  for (final d in devices) {
    wraps['${d['id']}'] = wrapFor(d['pub'] as String, mk, 'ik|$uid|${d['id']}');
  }
  return {'ct': b64u(cat([iv, ct])), 'commit': b64u(sha256(cat([utf8.encode('dwi-commit|'), mk]))), 'wraps': wraps};
}

/// Short safety number for a device key (same as the website's Settings → Devices).
String fingerprint(String pubB64) {
  final b = sha256(unb64u(pubB64));
  final parts = <String>[];
  for (var i = 0; i < 10; i += 2) {
    parts.add((((b[i] << 8) | b[i + 1]) % 100000).toString().padLeft(5, '0'));
  }
  return parts.join(' ');
}
