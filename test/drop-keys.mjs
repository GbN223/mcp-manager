// Vault keys of throwaway data dirs. Whatever starts the proxy, the dashboard or the vault on such a dir leaves one in
// the OS credential store, and Windows reads that store slower with every entry in it.
import { createRequire } from 'node:module';
import path from 'node:path';

const { Entry } = createRequire(import.meta.url)('@napi-rs/keyring');

/**
 * Deletes the keys of these data dirs. While other tests write to the store, Windows can call an entry absent or bring
 * a deleted one back, so this goes on until three rounds in a row find nothing.
 */
export function dropKeys(...dirs) {
  const entries = dirs.flatMap((d) => ['master-key', 'session-key'].map((k) => new Entry('mcp-manager', `${k}:${path.resolve(d)}`)));
  for (let quiet = 0, round = 0; quiet < 3 && round < 50; round++) {
    quiet = entries.filter((e) => e.deletePassword()).length ? 0 : quiet + 1;
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
  }
}
