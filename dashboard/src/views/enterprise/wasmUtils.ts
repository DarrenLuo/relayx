export const SAMPLE_WASM_WAT = `(module
  (import "env" "get_topic" (func $get_topic (param i32 i32) (result i32)))
  (import "env" "topic_matches" (func $topic_matches (param i32 i32 i32 i32) (result i32)))
  (import "env" "kv_incr" (func $kv_incr (param i32 i32 i64) (result i64)))
  (import "env" "add_prop" (func $add_prop (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0)  "seen")
  (data (i32.const 16) "alerts/#")
  (data (i32.const 32) "priority")
  (data (i32.const 48) "high")
  (func (export "on_hook") (param $hook_id i32) (result i32)
    (local $tlen i32)
    (drop (call $kv_incr (i32.const 0) (i32.const 4) (i64.const 1)))
    (local.set $tlen (call $get_topic (i32.const 256) (i32.const 256)))
    (if (call $topic_matches (i32.const 256) (local.get $tlen) (i32.const 16) (i32.const 8))
      (then (drop (call $add_prop (i32.const 32) (i32.const 8) (i32.const 48) (i32.const 4))))
    )
    (i32.const 0)
  )
)`;

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export async function readWasmOrWatFile(
  file: File,
): Promise<{ content: string; kind: 'wasm' | 'wat' }> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const isWasmMagic =
    bytes.length >= 4 &&
    bytes[0] === 0 &&
    bytes[1] === 0x61 &&
    bytes[2] === 0x73 &&
    bytes[3] === 0x6d;
  if (isWasmMagic || file.name.toLowerCase().endsWith('.wasm')) {
    return { content: bytesToBase64(bytes), kind: 'wasm' };
  }
  return { content: new TextDecoder().decode(bytes), kind: 'wat' };
}
