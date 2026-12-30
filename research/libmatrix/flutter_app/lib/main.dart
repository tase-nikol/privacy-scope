// libmatrix Flutter client: calls the TLS mirror once and logs what it saw.
//   variant default: dart:io HttpClient (BoringSSL inside the Dart VM; Flutter's default stack)
//   variant optin:   package:cronet_http (Cronet from Google Play services), the documented way
//                    to use the platform's Cronet from Flutter on Android
// Output: one logcat line "LIBMATRIX {json}" (tag flutter), same shape as the Kotlin app.
import 'dart:convert';
import 'dart:io';

import 'package:cronet_http/cronet_http.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

const _channel = MethodChannel('libmatrix');
const flutterVersion = String.fromEnvironment('LIBMATRIX_FLUTTER_VERSION', defaultValue: '?');
const cronetHttpVersion = String.fromEnvironment('CRONET_HTTP_VERSION', defaultValue: '?');

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const MaterialApp(home: Scaffold(body: Center(child: Text('libmatrix flutter')))));
  _run();
}

Future<void> _run() async {
  final params = Map<String, String?>.from(await _channel.invokeMethod('params'));
  final device = Map<String, Object?>.from(await _channel.invokeMethod('device'));
  final variant = params['variant'] ?? 'default';
  final runId = params['run'] ?? DateTime.now().millisecondsSinceEpoch.toString();
  final base = params['url'] ?? 'https://10.0.2.2:8443/mirror';
  final uri = Uri.parse('$base?lib=flutter_dart_io&variant=$variant&run=$runId');
  final sw = Stopwatch()..start();
  final out = <String, Object?>{
    'run': runId,
    'lib': 'flutter_dart_io',
    'variant': variant,
    'library': variant == 'optin' ? 'Flutter + cronet_http' : 'Flutter dart:io HttpClient',
    'library_version': variant == 'optin'
        ? 'cronet_http $cronetHttpVersion; Flutter $flutterVersion'
        : 'Dart ${Platform.version.split(' ').first}; Flutter $flutterVersion',
    'device': device,
  };
  try {
    String body;
    int status;
    if (variant == 'optin') {
      final engine = CronetEngine.build(cacheMode: CacheMode.disabled);
      final client = CronetClient.fromCronetEngine(engine, closeEngine: true);
      final r = await client.get(uri);
      status = r.statusCode;
      body = r.body;
      client.close();
    } else if (variant == 'default') {
      final ca = await rootBundle.load('assets/libmatrix_ca.pem');
      final ctx = SecurityContext(withTrustedRoots: true)..setTrustedCertificatesBytes(ca.buffer.asUint8List());
      final client = HttpClient(context: ctx);
      final req = await client.getUrl(uri);
      final res = await req.close();
      status = res.statusCode;
      body = await res.transform(utf8.decoder).join();
      client.close();
    } else {
      throw StateError("variant '$variant' not available for this client");
    }
    out['ok'] = true;
    out['http_status'] = status;
    out['mirror'] = jsonDecode(body);
  } catch (e) {
    out['ok'] = false;
    out['error'] = e.toString();
    out['mirror'] = null;
  }
  out['elapsed_ms'] = sw.elapsedMilliseconds;
  // Logcat splits long lines, so the JSON goes out in numbered chunks: LIBMATRIX-CHUNK <run> <i>/<n> <text>
  final json = jsonEncode(out);
  const size = 700;
  final n = (json.length + size - 1) ~/ size;
  for (var i = 0; i < n; i++) {
    final end = (i + 1) * size < json.length ? (i + 1) * size : json.length;
    // ignore: avoid_print
    print('LIBMATRIX-CHUNK $runId ${i + 1}/$n ${json.substring(i * size, end)}');
  }
}
