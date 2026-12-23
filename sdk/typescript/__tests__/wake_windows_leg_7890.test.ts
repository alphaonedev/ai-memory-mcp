// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

/**
 * #7890: the Windows leg of `readOwnerOnly` must bind its check to the bytes it
 * reads. The leg is exercised on any platform through `readOwnerOnlyWindows`.
 * The race is simulated with the `afterOpen` hook: the
 * hook swaps the path exactly where a local attacker would.
 */

import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
  renameSync,
  symlinkSync,
} from "node:fs";
import { join } from "node:path";
import { readOwnerOnlyWindows, WakeError } from "../src/wake.js";

const SECRET = "owner-only-credential";
const SWAPPED = "swapped-in-by-another-user";

describe("readOwnerOnlyWindows (#7890)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(process.env.TMPDIR ?? ".", "wake-7890-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const cred = (name = "cred.json"): string => {
    const p = join(dir, name);
    writeFileSync(p, SECRET, { mode: 0o600 });
    return p;
  };

  it("reads a regular 0600 file", () => {
    // On real Windows, Node's fstat reports mode 0666 on NTFS files and
    // checkBundleStat intentionally fails closed pending #6318 (see src/wake.ts).
    if (process.platform === "win32") {
      expect(() => readOwnerOnlyWindows(cred())).toThrow(WakeError);
      expect(() => readOwnerOnlyWindows(cred())).toThrow(/mode 0666/);
      return;
    }
    expect(readOwnerOnlyWindows(cred())).toBe(SECRET);
  });

  it("refuses a symlink", () => {
    const target = cred("real.json");
    const link = join(dir, "link.json");
    symlinkSync(target, link);
    expect(() => readOwnerOnlyWindows(link)).toThrow(WakeError);
  });

  it("refuses a file swapped in after the check (dev/ino mismatch)", () => {
    const p = cred();
    const evil = join(dir, "evil.json");
    writeFileSync(evil, SWAPPED, { mode: 0o600 });
    const swap = (): void => renameSync(evil, p);
    expect(() =>
      readOwnerOnlyWindows(p, { afterOpen: swap }),
    ).toThrow(WakeError);
  });

  it("refuses a symlink swapped in after the check", () => {
    const p = cred();
    const other = join(dir, "other.json");
    writeFileSync(other, SWAPPED, { mode: 0o600 });
    const link = join(dir, "l.json");
    symlinkSync(other, link);
    const swap = (): void => renameSync(link, p);
    expect(() =>
      readOwnerOnlyWindows(p, { afterOpen: swap }),
    ).toThrow(WakeError);
  });

  it("reports a missing credential file", () => {
    expect(() => readOwnerOnlyWindows(join(dir, "nope.json"))).toThrow(/nope\.json/);
  });

  it("refuses a directory", () => {
    const d = join(dir, "adir");
    mkdirSync(d);
    expect(() => readOwnerOnlyWindows(d)).toThrow(WakeError);
    expect(() => readOwnerOnlyWindows(d)).toThrow(/is not a regular file/);
  });

});
