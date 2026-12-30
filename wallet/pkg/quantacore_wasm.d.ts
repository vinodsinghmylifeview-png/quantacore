/* tslint:disable */
/* eslint-disable */

/**
 * Generates a new deterministic post-quantum wallet backed by a 24-word BIP-39 phrase.
 */
export function create_wallet(algo_id: number): string;

/**
 * Decrypts either a mobile or desktop QuantaCore encrypted `wallet.json`.
 */
export function decrypt_wallet_json(encrypted_json: string, password: string): string;

/**
 * Encrypts an unlocked wallet into the standard QuantaCore `wallet.json` format.
 */
export function encrypt_wallet_json(wallet_json: string, password: string): string;

/**
 * Runs a small batch of real QuantaCore Argon2id PoW hashes in WASM for pool share mining.
 */
export function mine_pool_batch(header_hex: string, network_id: number, share_bits: number, mem_kib: number, time_cost: number, start_nonce: bigint, batch_size: number): string;

/**
 * Restores a deterministic post-quantum wallet from a 24-word BIP-39 recovery phrase.
 */
export function restore_wallet(algo_id: number, phrase: string): string;

/**
 * Builds and signs a UTXO transaction 100% locally in the browser using WASM.
 */
export function sign_transaction(wallet_json: string, utxos_json: string, to_addr: string, amount_qcr: string, fee_qcr: string): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly create_wallet: (a: number) => [number, number, number, number];
    readonly decrypt_wallet_json: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly encrypt_wallet_json: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly mine_pool_batch: (a: number, b: number, c: number, d: number, e: number, f: number, g: bigint, h: number) => [number, number, number, number];
    readonly restore_wallet: (a: number, b: number, c: number) => [number, number, number, number];
    readonly sign_transaction: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => [number, number, number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
