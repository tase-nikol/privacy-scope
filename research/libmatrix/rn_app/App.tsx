// libmatrix React Native client: one fetch() to the TLS mirror, logged as LIBMATRIX-CHUNK lines.
// fetch() on Android runs on OkHttp; variant "optin" swaps in OkHttp on bundled Conscrypt
// (see MainActivity.kt).
import React, { useEffect } from 'react';
import { Text, View } from 'react-native';
import rnPackage from 'react-native/package.json';

type Props = {
  lib?: string;
  variant?: string;
  run?: string;
  url?: string;
  device?: Record<string, unknown>;
  okhttp_version?: string;
  conscrypt_version?: string;
};

function emit(runId: string, out: object) {
  // Logcat splits long lines, so the JSON goes out in numbered chunks.
  const json = JSON.stringify(out);
  const size = 700;
  const n = Math.ceil(json.length / size);
  for (let i = 0; i < n; i++) {
    console.log(`LIBMATRIX-CHUNK ${runId} ${i + 1}/${n} ${json.slice(i * size, (i + 1) * size)}`);
  }
}

export default function App(props: Props) {
  useEffect(() => {
    const variant = props.variant ?? 'default';
    const runId = props.run ?? String(Date.now());
    const base = props.url ?? 'https://10.0.2.2:8443/mirror';
    const started = Date.now();
    const out: Record<string, unknown> = {
      run: runId,
      lib: 'react_native_fetch',
      variant,
      library: variant === 'optin' ? 'React Native fetch + OkHttp on Conscrypt' : 'React Native fetch (OkHttp)',
      library_version:
        `react-native ${rnPackage.version}; okhttp ${props.okhttp_version}` +
        (variant === 'optin' ? `; conscrypt ${props.conscrypt_version}` : ''),
      device: props.device ?? {},
    };
    if (variant !== 'default' && variant !== 'optin') {
      emit(runId, { ...out, ok: false, error: `variant '${variant}' not available for this client`, mirror: null });
      return;
    }
    fetch(`${base}?lib=react_native_fetch&variant=${variant}&run=${runId}`, { cache: 'no-store' })
      .then(async r => emit(runId, { ...out, ok: true, http_status: r.status, mirror: JSON.parse(await r.text()), elapsed_ms: Date.now() - started }))
      .catch(e => emit(runId, { ...out, ok: false, error: String(e), mirror: null, elapsed_ms: Date.now() - started }));
  }, [props]);
  return (
    <View style={{ flex: 1, justifyContent: 'center', alignItems: 'center' }}>
      <Text>libmatrix react native</Text>
    </View>
  );
}
