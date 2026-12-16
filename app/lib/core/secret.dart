// Secret Share and Time Capsule links, sealed on this phone exactly like assets/e2e.js (secretSeal): the key travels
// only in the link after #k=, the server keeps ciphertext and a hash that proves the password.
import 'dart:convert';
import 'dart:typed_data';

import 'api.dart';
import 'e2e.dart';

class SealedSecret {
  SealedSecret(this.k, this.ct, this.blob, this.authHash);
  final String k, ct, authHash;
  final Uint8List? blob;
}

SealedSecret secretSeal(Map<String, dynamic> meta, Uint8List? bytes, String password) {
  final k = randBytes(32);
  final info = 'p|$password';
  final ck = hkdf(k, 'dws-key', info), auth = hkdf(k, 'dws-auth', info);
  final (iv, ct) = gcmEnc(ck, utf8.encode(jsonEncode(meta)), 'dws1');
  Uint8List? blob;
  if (bytes != null) {
    final (fiv, fct) = gcmEnc(ck, bytes, 'dwsf1');
    blob = cat([fiv, fct]);
  }
  return SealedSecret(b64u(k), b64u(cat([iv, ct])), blob, b64u(sha256(auth)));
}

String secretHintSeal(String kB64, Map<String, dynamic> obj) {
  final hk = hkdf(unb64u(kB64), 'dws-hint', 'h');
  final (iv, ct) = gcmEnc(hk, utf8.encode(jsonEncode(obj)), 'dwsh1');
  return b64u(cat([iv, ct]));
}

/// Creates the link. [opens] (seconds since epoch) makes a time capsule. Returns the full link with its key.
Future<String> createSecret({bool noShot = false, bool noSave = false, required String text, String url = '', Uint8List? file, String fileName = '', String fileMime = '', String password = '',
    int views = 1, int expires = 86400, int show = 0, int? opens, String from = '',
    bool schedule = false, String deliverTo = '', String capT = '', String capA = ''}) async {
  final meta = <String, dynamic>{'t': text.trim().isNotEmpty ? text : ''};
  if (url.isNotEmpty) meta['u'] = url;
  if (opens != null && from.isNotEmpty) meta['from'] = from;
  if (file != null) meta['f'] = {'n': fileName.length > 150 ? fileName.substring(0, 150) : fileName, 'm': fileMime, 's': file.length};
  // 2.10.62: the sender's protection, sealed inside (can't be removed) and in the link (read before opening)
  if (noShot) meta['ns'] = 1;
  if (noSave) meta['nd'] = 1;
  final s = secretSeal(meta, file, password);
  final fields = <String, String>{'_csrf': await Api.i.formCsrf(), 'ct': s.ct, 'auth_hash': s.authHash, 'pass': password.isNotEmpty ? '1' : '0'};
  if (opens != null) {
    fields['kind'] = schedule ? 'schedule' : 'capsule';
    fields['opens'] = '$opens';
    fields['hint'] = secretHintSeal(s.k, {'from': from});
    if (deliverTo.isNotEmpty) {
      // Sent by email at that time (from noreply), with the full link: the key goes only to that inbox.
      fields['deliver_to'] = deliverTo;
      fields['deliver_from'] = from;
      fields['deliver_link'] = '$kBase${schedule ? '/l/' : '/c/'}#k=${s.k}';
      fields['cap_t'] = capT;
      fields['cap_a'] = capA;
    }
  } else {
    fields['views'] = '$views';
    fields['expires'] = '$expires';
    fields['show'] = '$show';
  }
  if (s.blob != null) fields['ext'] = RegExp(r'\.([a-z0-9]{1,10})$', caseSensitive: false).firstMatch(fileName)?.group(1) ?? '';
  final r = await Api.i.upload('/api/secrets', '', fields, s.blob, filename: 'secret.bin');
  final extra = '${opens != null && !schedule ? '&o=$opens' : ''}${noShot ? '&ns=1' : ''}${noSave ? '&nd=1' : ''}';
  return '$kBase${schedule ? '/l/' : opens != null ? '/c/' : '/s/'}${r['id']}#k=${s.k}$extra';
}
