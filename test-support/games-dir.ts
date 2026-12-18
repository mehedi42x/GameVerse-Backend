// Locates the published game packages for the game-content tests
// (`npm run test:games`: farmverse*.test.ts, native-package.test.ts).
//
// Post-split the games do not live in this repo — they are published
// packages, never inbuilt here — so they are never copied/duplicated
// into GameVerse-Backend. Resolution order:
//   1. $GAMEVERSE_GAMES_DIR — explicit path to a games/ directory
//      (the one containing farmverse/, parkour-adventure/, egg-heist/).
//      A set-but-invalid value is a hard error, not a silent skip.
//   2. <repo>/games — pre-split / local checkout layout.
//   3. ../GameVerse-Android/games — sibling checkout (current home).
//   4. ../Gameverse/games — legacy sibling monorepo checkout.
// If none exists (standalone backend clone / CI), GAMES_DIR is null and
// gameTest() skips with the reason below instead of failing with a
// cryptic ENOENT; the rest of the suite still runs.
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import type { TestContext } from "node:test";

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

function isGamesDir(dir: string): boolean {
  return existsSync(join(dir, "farmverse", "scene.json")) &&
    existsSync(join(dir, "farmverse", "manifest.json"));
}

function resolveGamesDir(): string | null {
  const override = process.env.GAMEVERSE_GAMES_DIR?.trim();
  if (override) {
    const dir = resolve(override);
    if (!isGamesDir(dir)) {
      throw new Error(
        `GAMEVERSE_GAMES_DIR=${override} is not a games directory ` +
        `(expected ${join(dir, "farmverse", "scene.json")} to exist); ` +
        `point it at the games/ folder of a GameVerse-Android checkout`);
    }
    return dir;
  }
  const candidates = [
    join(REPO_ROOT, "games"),
    join(REPO_ROOT, "..", "GameVerse-Android", "games"),
    join(REPO_ROOT, "..", "Gameverse", "games"),
  ];
  const found = candidates.find(isGamesDir);
  return found ? resolve(found) : null;
}

export const GAMES_DIR: string | null = resolveGamesDir();

export const GAMES_SKIP_REASON: string | false = GAMES_DIR
  ? false
  : "game packages not found: clone GameVerse-Android beside this repo " +
    "(../GameVerse-Android/games) or set GAMEVERSE_GAMES_DIR=/path/to/games";

/** Absolute path inside the resolved games/ directory. */
export function gamePath(game: string, ...parts: string[]): string {
  if (!GAMES_DIR) throw new Error(String(GAMES_SKIP_REASON));
  return join(GAMES_DIR, game, ...parts);
}

/** test() that skips (with reason) when no games checkout is available. */
export function gameTest(
  name: string,
  fn: (t: TestContext) => void | Promise<void>,
): void {
  test(name, { skip: GAMES_SKIP_REASON }, fn);
}
