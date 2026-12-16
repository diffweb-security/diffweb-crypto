// End-to-end encryption for chat rooms. Byte-for-byte the same as assets/e2e.js on the website:
// envelopes "e2e1.<kid>.<iv>.<ct>" (AES-256-GCM, aad "dwm1|room|sender|kid"), message commitments
// (HMAC with a per-message franking key), encrypted files ("dwf1|room") and the per-device key wraps.
import 'package:shared_preferences/shared_preferences.dart';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:pointycastle/export.dart' as pc;

import 'api.dart';
import 'e2e.dart';
import 'session.dart';

final _env = RegExp(r'^e2e1\.(\d{1,9})\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]+)$');

bool isEnv(Object? s) => s is String && _env.hasMatch(s);

String _aad(String room, int sender, int kid) => 'dwm1|$room|$sender|$kid';
String wrapCtx(String room, Object kid, int deviceId) => 'rk|$room|$kid|$deviceId';

/// Every key version this device holds for one room.
class Keyring {
  Keyring(this.current, this.keys, {this.e2e = 2, this.rotate = false, this.devices, this.me = 0, this.secret});
  int current;
  final Map<int, Uint8List> keys;
  int e2e; // 2 encrypted, 0/3 not encrypted yet
  bool rotate;
  List<Map<String, dynamic>>? devices;
  int me;
  String? secret; // temporary rooms: the link secret
  bool get ready => keys[current] != null;

  Map<String, dynamic> toJson() => {'c': current, 'k': keys.map((k, v) => MapEntry('$k', b64u(v))), 'e': e2e, 's': secret};
  static Keyring fromJson(Map<String, dynamic> j) =>
      Keyring((j['c'] as num).toInt(), (j['k'] as Map).map((k, v) => MapEntry(int.parse(k as String), unb64u(v as String))), e2e: (j['e'] as num?)?.toInt() ?? 2, secret: j['s'] as String?);
}

/// Encrypts a JSON object for a room. Returns (envelope, commitment of [commitOf]).
(String, String) seal(Keyring ring, String room, int sender, Map<String, dynamic> obj, String commitOf) {
  final kid = ring.current, raw = ring.keys[kid];
  if (raw == null) throw StateError('no_key');
  final fk = randBytes(16);
  final body = {...obj, 'f': b64u(fk)};
  final (iv, ct) = gcmEnc(raw, utf8.encode(jsonEncode(body)), _aad(room, sender, kid));
  return ('e2e1.$kid.${b64u(iv)}.${b64u(ct)}', hmacB64(fk, 'dwc1|$room|$sender|$commitOf'));
}

/// Opens an envelope: the object, {'__locked': true} without the key, {'__bad': true} if it fails or the commitment is wrong.
Map<String, dynamic>? openEnv(Map<int, Uint8List> keys, String room, int sender, String env, [String? commit, String Function(Map<String, dynamic>)? commitField]) {
  final m = _env.firstMatch(env);
  if (m == null) return null;
  final kid = int.parse(m.group(1)!);
  final raw = keys[kid];
  if (raw == null) return {'__locked': true};
  try {
    final pt = gcmDec(raw, unb64u(m.group(2)!), unb64u(m.group(3)!), _aad(room, sender, kid));
    final o = Map<String, dynamic>.from(jsonDecode(utf8.decode(pt)) as Map);
    if (commit == null || commit.isEmpty) return o;
    final f = o['f'];
    if (f is! String) return {'__bad': true};
    final want = hmacB64(unb64u(f), 'dwc1|$room|$sender|${commitField != null ? commitField(o) : (o['t'] ?? '')}');
    return want == commit ? o : {'__bad': true};
  } catch (_) {
    return {'__bad': true};
  }
}

/// An encrypted file ready to upload.
class SealedFile {
  SealedFile(this.blob, this.meta, this.commit, this.size);
  final Uint8List blob;
  final String meta, commit;
  final int size;
}

SealedFile encryptFile(Keyring ring, String room, int sender, Uint8List plain, String name, String mime) {
  final fkey = randBytes(32);
  final h = b64u(sha256(plain));
  final (iv, ct) = gcmEnc(fkey, plain, 'dwf1|$room');
  final meta = {'n': name.length > 120 ? name.substring(0, 120) : name, 'm': mime, 's': plain.length, 'k': b64u(fkey), 'h': h};
  final (env, commit) = seal(ring, room, sender, meta, 'file:$h');
  return SealedFile(cat([iv, ct]), env, commit, plain.length);
}

/// Decrypts a downloaded file with its (already opened) meta; throws if it was changed.
Uint8List decryptFile(Map<String, dynamic> meta, String room, List<int> buf) {
  final b = Uint8List.fromList(buf);
  final pt = gcmDec(unb64u(meta['k'] as String), b.sublist(0, 12), b.sublist(12), 'dwf1|$room');
  if (b64u(sha256(pt)) != meta['h']) throw StateError('hash');
  return pt;
}

// ---------- temporary rooms: key from the invite link ----------

Uint8List linkRoomKey(String secret, [String password = '']) => hkdf(unb64u(secret), 'dwr1', 'room${password.isNotEmpty ? '|pw:$password' : ''}');
String keyCheck(List<int> raw, String pid) => hmacB64(raw, 'dw-kc|$pid').substring(0, 22);

// ---------- account rooms: keys wrapped for each device ----------

class RoomKeys {
  RoomKeys._();
  static final RoomKeys i = RoomKeys._();
  final Map<String, Keyring> _rings = {};

  /// Keyring for one saved chat, rotating to a new key version first when members or devices changed.
  Future<Keyring> account(String pid, {bool fresh = false}) async {
    if (!fresh && _rings[pid]?.ready == true) return _rings[pid]!;
    final (dev, devId) = await Session.i.device();
    for (var tries = 0;; tries++) {
      final res = await Api.i.get('/api/e2e/keys?rooms=${Uri.encodeQueryComponent(pid)}');
      final info = (res['rooms'] as Map?)?[pid];
      if (info is! Map) throw ApiError(404, 'no_room', 'Chat not found.');
      final wrapped = Map<String, dynamic>.from((info['keys'] as Map?) ?? const {});
      final keys = await compute(_unwrapAll, {'d': dev.d, 'pub': dev.pub, 'dev': devId, 'room': pid, 'w': wrapped});
      final ring = Keyring((info['kid'] as num).toInt(), keys,
          e2e: (info['e2e'] as num?)?.toInt() ?? 0, rotate: info['rotate'] == true, me: (info['me'] as num?)?.toInt() ?? 0,
          devices: (info['devices'] as List?)?.map((e) => Map<String, dynamic>.from(e as Map)).toList());
      _rings[pid] = ring;
      if (!ring.rotate || ring.devices == null || !ring.devices!.any((d) => (d['id'] as num).toInt() == devId)) return ring;
      try {
        return await _rotate(pid, ring);
      } on ApiError catch (e) {
        if (e.status == 409 && tries < 3) continue;
        if (e.status == 409) return ring;
        rethrow;
      }
    }
  }

  Future<Keyring> _rotate(String pid, Keyring ring) async {
    final raw = randBytes(32), next = ring.current + 1;
    final keys = await compute(_wrapAll, {'raw': raw, 'room': pid, 'kid': next, 'devs': ring.devices});
    await Api.i.post('/api/e2e/rotate', {'room': pid, 'kid': next, 'keys': keys});
    ring.keys[next] = raw;
    ring.current = next;
    ring.e2e = 2;
    ring.rotate = false;
    ring.devices = null;
    return ring;
  }

  void forget(String pid) => _rings.remove(pid);

  /// Asks this account's other devices to share older chat keys with this phone.
  Future<void> askOtherDevice() async {
    await Session.i.device();
    await Api.i.post('/api/e2e/request', {});
  }

  /// Gives this phone's chat keys to another device of the same account ("Share history").
  Future<int> shareHistory(int targetId, String targetPub) async {
    final (dev, devId) = await Session.i.device();
    final res = await Api.i.get('/api/e2e/keys?all=1');
    final rooms = Map<String, dynamic>.from((res['rooms'] as Map?) ?? const {});
    final keys = await compute(_rewrapAll, {'d': dev.d, 'pub': dev.pub, 'dev': devId, 'to': targetId, 'toPub': targetPub, 'rooms': rooms});
    final r = await Api.i.post('/api/e2e/share', {'device': targetId, 'keys': keys});
    return (r['added'] as num?)?.toInt() ?? 0;
  }

  /// Creates (or replaces) the backup key, sealed with a 6-digit PIN, and gives it every chat key this phone has.
  Future<int> createBackup(String pin) async {
    await Session.i.device();
    final st = await Api.i.post('/api/e2e/pin/start', {});
    final kp = await compute((_) => KeyPair.generate(), 0);
    final raw = unb64u(kp.pub);
    final r = await Api.i.post('/api/e2e/device', {'pub': kp.pub, 'label': 'Backup', 'backup': '1'});
    final id = (r['id'] as num).toInt();
    final salt = randBytes(16);
    final parts = await compute(_pinParts, {'pin': pin, 'salt': salt});
    final key = sha256(cat([utf8.encode('dw-pin-key|'), parts.$1, unb64u(st['s'] as String)]));
    final obj = {'d': kp.d, 'x': b64u(raw.sublist(1, 33)), 'y': b64u(raw.sublist(33, 65)), 'id': id};
    final (iv, ct) = gcmEnc(key, utf8.encode(jsonEncode(obj)), 'dw-backup-pin-v1');
    await Api.i.post('/api/e2e/backup', {'blob': 'p1.${b64u(cat([salt, iv, ct]))}', 'pinv': parts.$2});
    _kind = 'pin';
    final n = await shareHistory(id, kp.pub);
    // This phone made the backup, so it already has every key in it: restoring here would add nothing.
    (await SharedPreferences.getInstance()).setBool('dw_restored', true);
    return n;
  }

  /// A fresh 25-character recovery code, 5 groups of 5 (no 0, 1, I or O). Same alphabet as the website.
  static String newBackupCode() {
    const a = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    final r = randBytes(25), b = StringBuffer();
    for (var i = 0; i < 25; i++) {
      b.write(a[r[i] % 32]);
      if (i % 5 == 4 && i < 24) b.write('-');
    }
    return b.toString();
  }

  String? _kind;

  /// 'pin', 'code' or '' (no backup). Asked once, then remembered, to stay well inside the server's hourly limit.
  Future<String> backupKind({bool fresh = false}) async {
    if (!fresh && _kind != null) return _kind!;
    await Session.i.device();
    final b = await Api.i.get('/api/e2e/backup');
    final blob = b['blob'];
    return _kind = (blob is! String || blob.isEmpty) ? '' : (blob.startsWith('p1.') ? 'pin' : 'code');
  }

  void forgetBackupKind() => _kind = null;

  /// Creates (or replaces) the backup key, sealed with a 25-character recovery code. Nothing on the server helps to
  /// open it, so it does not depend on the server's try limit. The code itself is never sent.
  Future<int> createBackupCode(String code) async {
    if (code.toUpperCase().replaceAll(RegExp(r'[^A-Z0-9]'), '').length != 25) throw ApiError(422, 'bad_code', 'That recovery code is not complete.');
    await Session.i.device();
    final kp = await compute((_) => KeyPair.generate(), 0);
    final raw = unb64u(kp.pub);
    final r = await Api.i.post('/api/e2e/device', {'pub': kp.pub, 'label': 'Backup', 'backup': '1'});
    final id = (r['id'] as num).toInt();
    final salt = randBytes(16);
    final key = await compute(_codeKey, {'code': code, 'salt': salt});
    final obj = {'d': kp.d, 'x': b64u(raw.sublist(1, 33)), 'y': b64u(raw.sublist(33, 65)), 'id': id};
    final (iv, ct) = gcmEnc(key, utf8.encode(jsonEncode(obj)), 'dw-backup-v1');
    final blob = b64u(cat([salt, iv, ct]));
    // Open it again with the code before saving: a backup that can't be opened must never be stored.
    final back = await _openCode(code, blob);
    if (back['d'] != kp.d) throw ApiError(500, 'bad_backup', 'Could not make the backup. Try again.');
    await Api.i.post('/api/e2e/backup', {'blob': blob});
    _kind = 'code';
    final n = await shareHistory(id, kp.pub);
    (await SharedPreferences.getInstance()).setBool('dw_restored', true);
    return n;
  }

  Future<Map> _openCode(String code, String blob) async {
    final raw = unb64u(blob);
    final key = await compute(_codeKey, {'code': code, 'salt': raw.sublist(0, 16)});
    try {
      return jsonDecode(utf8.decode(gcmDec(key, raw.sublist(16, 28), raw.sublist(28), 'dw-backup-v1'))) as Map;
    } catch (_) {
      throw ApiError(403, 'code_wrong', 'That recovery code is not right. Check it and try again.');
    }
  }

  /// Restores older messages from the backup: the 6-digit PIN, or the recovery code, whichever this account uses.
  Future<int> restoreBackup(String secret) async {
    final (dev, devId) = await Session.i.device();
    final b = await Api.i.get('/api/e2e/backup');
    final blob = b['blob'];
    if (blob is! String || blob.isEmpty) throw ApiError(404, 'no_backup', 'No backup is set up for this account.');
    final Map obj;
    if (blob.startsWith('p1.')) {
      _kind = 'pin';
      final pin = secret.replaceAll(RegExp(r'\s'), '');
      if (!RegExp(r'^\d{6}$').hasMatch(pin)) throw ApiError(422, 'bad_pin', 'Enter your 6-digit backup PIN.');
      final raw = unb64u(blob.substring(3));
      final parts = await compute(_pinParts, {'pin': pin, 'salt': raw.sublist(0, 16)});
      final r = await Api.i.post('/api/e2e/pin/unlock', {'v': parts.$2});
      final key = sha256(cat([utf8.encode('dw-pin-key|'), parts.$1, unb64u(r['s'] as String)]));
      obj = jsonDecode(utf8.decode(gcmDec(key, raw.sublist(16, 28), raw.sublist(28), 'dw-backup-pin-v1'))) as Map;
    } else {
      _kind = 'code';
      obj = await _openCode(secret, blob);
    }
    final bk = await Api.i.get('/api/e2e/backup-keys');
    final rooms = Map<String, dynamic>.from((bk['rooms'] as Map?) ?? const {});
    final bdev = (obj['id'] as num).toInt();
    final keys = await compute(_rewrapAll, {
      'd': obj['d'], 'pub': '', 'dev': bdev, 'to': devId, 'toPub': dev.pub,
      'rooms': rooms.map((k, v) => MapEntry(k, {'keys': v})),
    });
    final s = await Api.i.post('/api/e2e/share', {'device': devId, 'via': 'backup', 'keys': keys});
    _rings.clear();
    return (s['added'] as num?)?.toInt() ?? 0;
  }

  /// Kept for older callers: the PIN (or the code) goes through the same door.
  Future<int> restoreWithPin(String pin) => restoreBackup(pin);
}

Map<int, Uint8List> _unwrapAll(Map<String, dynamic> a) {
  final k = KeyPair(a['d'] as String, a['pub'] as String);
  final out = <int, Uint8List>{};
  (a['w'] as Map).forEach((kid, w) {
    try {
      out[int.parse('$kid')] = unwrap(k, w as String, wrapCtx(a['room'] as String, kid, a['dev'] as int));
    } catch (_) {}
  });
  return out;
}

Map<String, String> _wrapAll(Map<String, dynamic> a) {
  final out = <String, String>{};
  for (final d in (a['devs'] as List)) {
    final id = (d['id'] as num).toInt();
    out['$id'] = wrapFor(d['pub'] as String, a['raw'] as Uint8List, wrapCtx(a['room'] as String, a['kid'], id));
  }
  return out;
}

Map<String, Map<String, String>> _rewrapAll(Map<String, dynamic> a) {
  final k = KeyPair(a['d'] as String, a['pub'] as String);
  final out = <String, Map<String, String>>{};
  (a['rooms'] as Map).forEach((room, info) {
    ((info as Map)['keys'] as Map? ?? const {}).forEach((kid, w) {
      try {
        final raw = unwrap(k, w as String, wrapCtx(room as String, kid, a['dev'] as int));
        (out[room] ??= {})['$kid'] = wrapFor(a['toPub'] as String, raw, wrapCtx(room, kid, a['to'] as int));
      } catch (_) {}
    });
  });
  return out;
}

/// PBKDF2-SHA256 (310 000 rounds) of the recovery code (letters and digits only, upper case). Runs in a background isolate.
Uint8List _codeKey(Map<String, dynamic> a) {
  final norm = (a['code'] as String).toUpperCase().replaceAll(RegExp(r'[^A-Z0-9]'), '');
  final d = pc.PBKDF2KeyDerivator(pc.HMac(pc.SHA256Digest(), 64))..init(pc.Pbkdf2Parameters(Uint8List.fromList(a['salt'] as List<int>), 310000, 32));
  return d.process(Uint8List.fromList(utf8.encode(norm)));
}

/// Test door: the same sealing the app uses for a recovery code backup.
@visibleForTesting
Uint8List codeKeyForTest(String code, List<int> salt) => _codeKey({'code': code, 'salt': salt});

/// PBKDF2-SHA256 (310 000 rounds) of the PIN, and the proof sent to the server. Runs in a background isolate.
(Uint8List, String) _pinParts(Map<String, dynamic> a) {
  final norm = (a['pin'] as String).replaceAll(RegExp(r'\D'), '');
  final d = pc.PBKDF2KeyDerivator(pc.HMac(pc.SHA256Digest(), 64))..init(pc.Pbkdf2Parameters(Uint8List.fromList(a['salt'] as List<int>), 310000, 32));
  final k = d.process(Uint8List.fromList(utf8.encode(norm)));
  return (k, b64u(sha256(cat([k, utf8.encode('dw-pin-v1')]))));
}
