import { sha256 } from "@noble/hashes/sha2.js";
import { wordlist } from "@scure/bip39/wordlists/english";

// ── PREVIEW — ALPHA-1-RECOVERY-1-20261107：24 詞 Recovery Key 助記詞與 Phase 1 抽查 ─────────────────────────
// §4.4 L4954-L4985：RK.private（32 位元組 Ed25519 seed）以 BIP39 相容格式轉 24 詞：256 位元＋SHA-256 首 8 位元校驗，
// 每 11 位元一個英文詞表索引。只在 crypto-worker 內使用。解析只接受 ASCII 字母詞（大寫轉小寫），不做任何 Unicode 正規化
// （審計 A13：瀏覽器 normalize 的 Unicode 版本不固定）；任何不符一律 EC_MNEMONIC_VERIFICATION_FAILED（§7.5 L8269）。
// §4.4.1 L5077-L5085：抽查五個不同索引、每題三選一（正解＋兩個字典混淆詞），答案只留在 Worker。
// JS 字串無法歸零：詞字串的生命週期由呼叫端縮到最短（已登記）。未簽發；無 secure 宣稱。
export const PHRASE_LENGTH = 24;
export const QUIZ_PROMPTS = 5;
export const QUIZ_CHOICES = 3;
const SEED_BYTES = 32;
const FAILURE = "EC_MNEMONIC_VERIFICATION_FAILED";
const lookup = new Map(wordlist.map((word, index) => [word, index]));

export type QuizPrompt = { position: number; choices: string[] };
export type Quiz = { prompts: QuizPrompt[]; expected: string[] };

/** 32 位元組 seed → 24 個詞表索引（seed‖SHA-256(seed)[0]，大端序每 11 位元）。 */
export function phraseIndexes(seed: Uint8Array): number[] {
  if (seed.length !== SEED_BYTES) throw new Error("EC_INVALID_REQUEST");
  const bits = new Uint8Array(SEED_BYTES + 1);
  bits.set(seed);
  bits[SEED_BYTES] = sha256(seed)[0];
  const indexes: number[] = [];
  for (let word = 0; word < PHRASE_LENGTH; word += 1) {
    let value = 0;
    for (let bit = word * 11; bit < word * 11 + 11; bit += 1) value = (value << 1) | ((bits[bit >> 3] >> (7 - (bit & 7))) & 1);
    indexes.push(value);
  }
  bits.fill(0);
  return indexes;
}

export function phraseWords(indexes: number[]): string[] {
  return indexes.map((index) => wordlist[index]);
}

/** 嚴格解析：空白分隔、恰 24 個 ASCII 字母詞且皆在英文詞表內。只回索引；校驗由 phraseSeed 檢查。 */
export function parsePhrase(text: unknown): number[] {
  if (typeof text !== "string") throw new Error(FAILURE);
  const tokens = text.trim().split(/[ \t\r\n]+/u);
  if (tokens.length !== PHRASE_LENGTH) throw new Error(FAILURE);
  const indexes: number[] = [];
  for (const token of tokens) {
    if (!/^[A-Za-z]{3,8}$/u.test(token)) throw new Error(FAILURE);
    const index = lookup.get(token.toLowerCase());
    if (index === undefined) throw new Error(FAILURE);
    indexes.push(index);
  }
  return indexes;
}

/** 24 個索引 → 32 位元組 seed；校驗位元不符即拒絕。 */
export function phraseSeed(indexes: number[]): Uint8Array {
  if (indexes.length !== PHRASE_LENGTH || indexes.some((index) => !Number.isInteger(index) || index < 0 || index > 2047)) throw new Error(FAILURE);
  const bits = new Uint8Array(SEED_BYTES + 1);
  indexes.forEach((value, word) => {
    for (let offset = 0; offset < 11; offset += 1) {
      if ((value >> (10 - offset)) & 1) { const bit = word * 11 + offset; bits[bit >> 3] |= 1 << (7 - (bit & 7)); }
    }
  });
  const seed = bits.slice(0, SEED_BYTES);
  const checksum = bits[SEED_BYTES];
  bits.fill(0);
  if (sha256(seed)[0] !== checksum) { seed.fill(0); throw new Error(FAILURE); }
  return seed;
}

/** random(bound) 須回傳 [0, bound) 的均勻整數；Worker 以 crypto.getRandomValues 拒絕取樣提供。 */
export function buildQuiz(indexes: number[], random: (bound: number) => number): Quiz {
  const positions: number[] = [];
  while (positions.length < QUIZ_PROMPTS) {
    const position = random(PHRASE_LENGTH) + 1;
    if (!positions.includes(position)) positions.push(position);
  }
  const prompts: QuizPrompt[] = []; const expected: string[] = [];
  for (const position of positions) {
    const correct = indexes[position - 1];
    const picked = [correct];
    while (picked.length < QUIZ_CHOICES) {
      const decoy = random(wordlist.length);
      if (!picked.includes(decoy)) picked.push(decoy);
    }
    for (let index = picked.length - 1; index > 0; index -= 1) {
      const swap = random(index + 1);
      [picked[index], picked[swap]] = [picked[swap], picked[index]];
    }
    prompts.push({ position, choices: picked.map((choice) => wordlist[choice]) });
    expected.push(wordlist[correct]);
  }
  return { prompts, expected };
}

/** 五題全對才為 true；逐題比較完再回傳，不依第一個錯誤提早結束。 */
export function checkQuiz(quiz: Quiz, answers: unknown): boolean {
  if (!Array.isArray(answers) || answers.length !== quiz.expected.length) return false;
  let mismatch = 0;
  quiz.expected.forEach((expected, index) => { mismatch |= answers[index] === expected ? 0 : 1; });
  return mismatch === 0;
}
