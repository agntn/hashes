import { spawn, spawnSync } from "node:child_process";
import { argon2Sync, createHash, createHmac, hkdfSync, pbkdf2Sync, scryptSync } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { describe, expect, it } from "vite-plus/test";
import pkg from "../package.json" with { type: "json" };
import { hashComputeMany, hashVerifyMany } from "../src/tool-operations.ts";

const switches = new Set([
  "CI",
  "FORCE_COLOR",
  "NO_COLOR",
  "NODE_DISABLE_COLORS",
  "HASHES_DIST",
  "TEST",
]);
const env = {
  ...Object.fromEntries(Object.entries(process.env).filter(([key]) => !switches.has(key))),
  TERM: "xterm-256color",
};

function run(args: readonly string[], input?: string) {
  const { status, stderr, stdout } = spawnSync(process.execPath, ["src/cli.ts", ...args], {
    encoding: "utf8",
    env,
    ...(input === undefined ? {} : { input }),
  });
  return { code: status, stderr, stdout };
}

const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");

describe("hashes CLI", () => {
  it("lists every command once, in the order the tools come, without colors", () => {
    const help = run(["--help"]);
    const usage = run(["hash", "--help"]);
    const commands = help.stdout
      .split("\n")
      .filter((line) => line.startsWith("  "))
      .map((line) => line.trim().split(/\s{2,}/)[0]);

    expect(commands).toEqual([
      "hash",
      "hmac",
      "verify",
      "extend",
      "identify",
      "search",
      "algorithms, info",
      "lookup",
      "manifest",
      "check",
      "mcp",
    ]);
    expect(usage.stdout).toContain("USAGE hashes hash [OPTIONS] <ALGORITHM> <INPUT...>");
    expect(usage.stdout).toContain(
      "previous digest (all but scrypt, pbkdf2, hkdf, evp-bytestokey, argon2id, argon2i, argon2d, bcrypt)",
    );
    expect(usage.stdout).toContain("Seed value for xxHash (xxhash)");
    expect(usage.stdout).toContain(
      "Fingerprint length in bits, 128 to 256 in steps of 32 (haval); 64 for XXH64, 32 for XXH32, the one lz4 frames use (xxhash)",
    );
    for (const output of [help, usage]) {
      expect(output.stdout + output.stderr).not.toContain("\u001B");
    }
  });

  it("prints its version instead of hashing the flag", () => {
    expect(run(["--version"])).toMatchObject({ code: 0, stdout: `${pkg.version}\n` });
  });

  it("hashes text with the algorithm as the first word", () => {
    expect(run(["sha256", "abc"])).toMatchObject({
      code: 0,
      stdout: `${sha256("abc")}\n`,
      stderr: "",
    });
    expect(run(["hash", "md5", "hello", "-e", "base64"]).stdout).toBe(
      `${createHash("md5").update("hello").digest("base64")}\n`,
    );
  });

  it("hashes stdin for -, byte for byte, and writes binary digests as bytes", () => {
    const bytes = Buffer.from([0xff, 0x00, 0xfe]);
    const piped = spawnSync(process.execPath, ["src/cli.ts", "sha256", "-"], { env, input: bytes });
    const binary = spawnSync(process.execPath, ["src/cli.ts", "md5", "abc", "-e", "binary"], {
      env,
    });

    expect(run(["sha256", "-"], "piped bytes").stdout).toBe(`${sha256("piped bytes")}\n`);
    expect(piped.stdout.toString()).toBe(`${createHash("sha256").update(bytes).digest("hex")}\n`);
    expect(binary.stdout).toEqual(createHash("md5").update("abc").digest());
  });

  it("hashes the bytes --input-encoding hex spells, from the argument or stdin", () => {
    const key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const hash160 = "751e76e8199196d454941c45d1b3a323f1433bd6\n";

    expect(run(["hash160", key, "--input-encoding", "hex"]).stdout).toBe(hash160);
    expect(run(["hash160", "-", "--input-encoding", "hex"], `${key}\n`).stdout).toBe(hash160);
    expect(run(["hmac", "sha256", "AA==", "k", "--input-encoding", "base64"]).stdout).toBe(
      `${createHmac("sha256", "k")
        .update(Buffer.from([0]))
        .digest("hex")}\n`,
    );
    expect(run(["verify", "sha256", "00", sha256("\0"), "--input-encoding", "hex"]).code).toBe(0);
    expect(run(["sha256", "0x00", "--input-encoding", "hex"])).toMatchObject({
      code: 1,
      stderr: "Invalid option input=4 characters: must be hex digit pairs, without a 0x prefix\n",
    });
  });

  it("reads the HMAC key as --key-encoding says", () => {
    const key = Buffer.alloc(20, 0xaa);
    const hmac = `${createHmac("sha256", key).update("m").digest("hex")}\n`;

    expect(run(["hmac", "sha256", "m", key.toString("hex"), "--key-encoding", "hex"]).stdout).toBe(
      hmac,
    );
    expect(
      run(["hmac", "sha256", "m", key.toString("base64"), "--key-encoding", "base64"]).stdout,
    ).toBe(hmac);
    expect(run(["hmac", "sha256", "m", "k", "--key-encoding", "latin1"])).toMatchObject({
      code: 1,
      stderr: "Invalid arguments at --key-encoding: must be one of utf8, hex, base64\n",
    });
  });

  it("keeps a drawn KDF salt on stderr and the digest alone on stdout", () => {
    const { stderr, stdout } = run(["pbkdf2", "pw", "--iterations", "1000"]);
    const salt = /^iterations 1000, digest sha512, keyLength 64, salt ([0-9a-f]{64})\n$/.exec(
      stderr,
    )?.[1];

    expect(salt).toBeDefined();
    expect(stdout).toBe(
      `${pbkdf2Sync("pw", Buffer.from(salt ?? "", "hex"), 1000, 64, "sha512").toString("hex")}\n`,
    );
  });

  it("verifies and exits 1 on a mismatch, base64 case-sensitively", () => {
    const base64 = createHash("sha256").update("abc").digest("base64");

    expect(run(["verify", "sha256", "abc", sha256("abc").toUpperCase()])).toMatchObject({
      code: 0,
    });
    expect(run(["verify", "sha256", "abc", base64, "-e", "base64"]).stdout).toMatch(/^MATCH/);
    const lowered = run(["verify", "sha256", "abc", base64.toLowerCase(), "-e", "base64"]);
    expect(lowered.code).toBe(1);
    expect(lowered.stdout).toMatch(/^MISMATCH/);
  });

  it("verifies and searches a published prefix with --match prefix, exit 1 on a miss", () => {
    const digest = sha256("Terminator 2");
    const verified = run(["verify", "sha256", "Terminator 2", "cf2e502", "--match", "prefix"]);
    const missed = run(["verify", "sha256", "Terminator 2", "cf2e503", "--match", "prefix"]);
    const found = run([
      "search",
      "cf2e502d",
      "Terminator",
      "2",
      "--match",
      "prefix",
      "--algorithms",
      "sha256",
    ]);
    const base64 = run(["verify", "sha256", "abc", "ungW", "-e", "base64", "--match", "prefix"]);

    expect(verified).toMatchObject({ code: 0 });
    expect(verified.stdout).toBe(
      `MATCH sha256 ${digest}\n  Compared a prefix of 28 bits, a wrong input passes 1 in 2^28.\n`,
    );
    expect(missed.code).toBe(1);
    expect(missed.stdout).toMatch(/^MISMATCH sha256\n  expected cf2e503\n/);
    expect(found.code).toBe(0);
    expect(found.stdout.split("\n").at(-2)).toBe(`digest ${digest}`);
    expect(found.stderr).toContain("prefix of 32 bits, a wrong input passes 1 in 2^32");
    expect(base64.code).toBe(1);
    expect(base64.stderr).toContain("a prefix is hex digits; leave encoding out");
  });

  it("hashes several inputs into the lines hashes_compute_many gives, each quoted word kept whole", () => {
    const list = run(["sha256", "hello world", "foo", "b\u202E\nMATCH"]);
    const tool = hashComputeMany({
      algorithm: "sha256",
      inputs: ["hello world", "foo", "b\u202E\nMATCH"],
    });

    expect(list).toEqual({
      code: 0,
      stderr: "3 inputs, sha256, hex, 32 bytes\n",
      stdout: [
        `${sha256("hello world")}  "hello world"`,
        `${sha256("foo")}  "foo"`,
        `${sha256("b\u202E\nMATCH")}  "b\\u202e\\nMATCH"`,
        "",
      ].join("\n"),
    });
    expect(list.stderr + list.stdout).toBe(`${tool.content[0]?.text}\n`);
    expect(run(["sha256", "-", "x"], "piped").stdout).toBe(
      `${sha256("piped")}  "-"\n${sha256("x")}  "x"\n`,
    );
  });

  it("keeps a list going past an input it can't read, then exits 1", () => {
    const bad = run(["sha256", "00", "0x00", "--input-encoding", "hex"]);

    expect(bad).toMatchObject({ code: 1, stderr: "2 inputs, sha256, hex, 32 bytes\n" });
    expect(bad.stdout).toBe(
      `${sha256("\0")}  "00"\nERROR  "0x00"  Invalid option input=4 characters: must be hex digit pairs, without a 0x prefix\n`,
    );
    expect(run(["sha256", "-", "-"], "x")).toMatchObject({
      code: 1,
      stdout: "",
      stderr: "Invalid option input=-: stdin reads once, so only one input can be -\n",
    });
    expect(run(["md5", "a", "b", "-e", "binary"])).toMatchObject({
      code: 1,
      stdout: "",
      stderr:
        "Invalid option encoding=binary: writes one digest alone; hash several inputs in hex or base64\n",
    });
  });

  it("hashes a file's bytes with --file, and keeps a path without it as text", () => {
    const dir = mkdtempSync(join(tmpdir(), "hashes-cli-file-"));
    try {
      const file = join(dir, "fixture.txt");
      writeFileSync(file, "hello\n");

      expect(run(["hash", "sha256", "--file", file])).toMatchObject({
        code: 0,
        stdout: `${sha256("hello\n")}\n`,
      });
      expect(run(["sha256", file]).stdout).toBe(`${sha256(file)}\n`);
      expect(run(["md5", "-f", file, join(dir, "nope")])).toMatchObject({
        code: 1,
        stderr: `2 files, md5, hex, 16 bytes\nERROR  ${JSON.stringify(join(dir, "nope"))}  Can't read ${JSON.stringify(join(dir, "nope"))}: ENOENT\n`,
        stdout: `${createHash("md5").update("hello\n").digest("hex")}  ${file}\n`,
      });
      const long = join(dir, `${"x".repeat(80)} b\\c\nd`);
      writeFileSync(long, "long");
      const lines = run(["sha256", "-f", file, long]).stdout;
      expect(lines).toBe(
        `${sha256("hello\n")}  ${file}\n\\${sha256("long")}  ${long.replaceAll("\\", "\\\\").replace("\n", "\\n")}\n`,
      );
      expect(spawnSync("sha256sum", ["--check", "--status"], { input: lines }).status).toBe(0);
      const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
      const relative = spawnSync(process.execPath, [cli, "sha256", "-f", "fixture.txt"], {
        cwd: dir,
        encoding: "utf8",
        env,
      });
      expect(relative.stdout).toBe(`${sha256("hello\n")}\n`);
      const listed = spawnSync(
        process.execPath,
        [cli, "sha256", "-f", "fixture.txt", long.slice(dir.length + 1)],
        {
          cwd: dir,
          encoding: "utf8",
          env,
        },
      ).stdout;
      expect(run(["check", "-", dir, "-a", "sha256"], listed).code).toBe(0);
      expect(run(["pbkdf2", "-f", file, long, "--iterations", "1"])).toMatchObject({
        code: 1,
        stderr: "Invalid option salt=drawn: differs per file; pass one so every line fits\n",
      });
      expect(run(["sha256", "-f", file, "--input-encoding", "hex"])).toMatchObject({
        code: 1,
        stderr:
          "Invalid option inputEncoding=hex: reads text; --file hashes the file's bytes as they are\n",
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("marks manifest as a write, since -o replaces a file, and check as a read", async () => {
    const { checkCommand, manifestCommand } = await import("../src/cli-commands.ts");

    expect([manifestCommand.effect, manifestCommand.idempotent]).toEqual(["write", true]);
    expect(checkCommand.effect).toBe("read");
  });

  it("writes a manifest, checks it, then names what changed and exits 1", () => {
    const dir = mkdtempSync(join(tmpdir(), "hashes-cli-manifest-"));
    try {
      mkdirSync(join(dir, "sub"));
      writeFileSync(join(dir, "a b.txt"), "a");
      writeFileSync(join(dir, "sub/c"), "c");
      const sums = join(dir, "SUMS");

      expect(run(["manifest", "sha256", dir, "-o", sums])).toMatchObject({
        code: 0,
        stdout: "",
        stderr: "2 files, sha256\n",
      });
      expect(readFileSync(sums, "utf8")).toBe(
        `SHA256 (a b.txt) = ${sha256("a")}\nSHA256 (sub/c) = ${sha256("c")}\n`,
      );
      expect(run(["check", sums, dir, "--strict"])).toMatchObject({
        code: 0,
        stderr: "OK: 2 files match\n",
        stdout: 'OK          "a b.txt"\nOK          "sub/c"\n',
      });

      writeFileSync(join(dir, "a b.txt"), "changed");
      writeFileSync(join(dir, "new"), "n");
      expect(run(["check", sums, dir, "--strict", "-q"])).toMatchObject({
        code: 1,
        stderr: "FAILED: 2 of 3 files\n",
        stdout: 'MISMATCH    "a b.txt"\nEXTRA       "new"\n',
      });
      expect(run(["check", "-", dir, "-a", "sha256"], `${sha256("c")}  sub/c\n`)).toMatchObject({
        code: 0,
      });
      const bad = join(dir, "BAD");
      writeFileSync(
        bad,
        Buffer.concat([
          Buffer.from("SHA256 ("),
          Buffer.from([0xff]),
          Buffer.from(`) = ${sha256("c")}\n`),
        ]),
      );
      expect(run(["check", bad, dir])).toMatchObject({
        code: 1,
        stdout: "",
        stderr: `The manifest ${JSON.stringify(bad)} is not UTF-8, so its paths can't be trusted\n`,
      });
      expect(run(["check", join(dir, "nope")])).toMatchObject({
        code: 1,
        stderr: `Can't read the manifest ${JSON.stringify(join(dir, "nope"))}: ENOENT\n`,
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("gives every input of a KDF list its own drawn salt on its line", () => {
    const { code, stderr, stdout } = run(["pbkdf2", "a", "b", "--iterations", "1000"]);
    const lines = stdout.trimEnd().split("\n");

    expect(code).toBe(0);
    expect(stderr).toBe(
      "2 inputs, pbkdf2, hex, 64 bytes, iterations 1000, digest sha512, keyLength 64\n",
    );
    expect(lines).toHaveLength(2);
    for (const [index, password] of ["a", "b"].entries()) {
      const [digest, label, salt] = (lines[index] ?? "").split("  ");
      expect(label).toBe(`"${password}"`);
      expect(digest).toBe(
        pbkdf2Sync(password, Buffer.from(salt?.slice(5) ?? "", "hex"), 1000, 64, "sha512").toString(
          "hex",
        ),
      );
    }
  });

  it("HMACs with HAVAL's passes and length, and takes no rounds", () => {
    /* PHP 8.5.11: hash_hmac("haval160,3", "what do ya want for nothing?", "Jefe"). */
    expect(run(["hmac", "haval", "what do ya want for nothing?", "Jefe", "--bits", "160"])).toEqual(
      {
        code: 0,
        stderr: "",
        stdout: "3c08cd84a4cf016876d7bdae17cb96161fcbd24a\n",
      },
    );
    expect(run(["hmac", "sha256", "m", "k", "--rounds", "2"])).toMatchObject({ code: 1 });
    expect(run(["hmac", "sha256", "m", "k", "--rounds", "2"]).stderr).toContain(
      'unknown option "--rounds"',
    );
    expect(run(["hmac", "sha256", "m", "k", "--bits", "160"])).toEqual({
      code: 1,
      stderr: "Invalid option bits=160: sha256 takes no parameters\n",
      stdout: "",
    });
  });

  it("extends HAVAL-256 with its passes and bits as JSON, and names bits 256 without them", () => {
    /* PHP 8.5.11: hash("haval256,4", "k3y" . "user=a" . $padding . "&admin=1"). */
    const digest = "206c3be5e68bae6a479028c23a69b369bc643dc7d106260a89b4a8f4506334f2";
    const args = ["extend", "haval", digest, "--message", "user=a", "--suffix", "&admin=1"];
    const forged = run([
      ...args,
      "--secret-length",
      "3",
      "--parameters",
      '{"passes":4,"bits":256}',
    ]);

    expect(forged.code).toBe(0);
    expect(forged.stdout.split("\n").slice(2, 4)).toEqual([
      "haval, passes 4, bits 256, secret of 3 bytes",
      "digest  742f315b0257b1345e7fc65dcf9fef3b963d1d3f72f19c50cec93da4676a45e0",
    ]);
    expect(run([...args, "--secret-length", "3"])).toEqual({
      code: 1,
      stderr:
        "Invalid option bits=128: haval extends with bits 256, where the digest is the whole state\n",
      stdout: "",
    });
  });

  it("HMACs several inputs under the key that comes last", () => {
    const tag = (text: string): string => createHmac("sha256", "k").update(text).digest("hex");

    expect(run(["hmac", "sha256", "m", "k"]).stdout).toBe(`${tag("m")}\n`);
    expect(run(["hmac", "sha256", "a", "b c", "k"])).toEqual({
      code: 0,
      stderr: "2 inputs, HMAC-sha256, hex, 32 bytes\n",
      stdout: `${tag("a")}  "a"\n${tag("b c")}  "b c"\n`,
    });
  });

  it("verifies several candidates against the digest that comes last, exit 1 when none gives it", () => {
    const md5 = createHash("md5").update("hello").digest("hex");
    const one = run(["verify", "md5", "nope", "hello", md5]);
    const none = run(["verify", "md5", "x", "y", md5]);
    const tool = hashVerifyMany({ algorithm: "md5", inputs: ["nope", "hello"], expected: md5 });

    expect(one).toMatchObject({ code: 0, stderr: "" });
    expect(one.stdout).toBe(`${tool.content[0]?.text}\n`);
    expect(one.stdout).toContain(`\nmatch     ${md5}  "hello"\n`);
    expect(none.code).toBe(1);
    expect(none.stdout).toMatch(/^MISMATCH: none of 2 inputs gives the expected md5 digest\n/);
  });

  it("identifies several hashes, a block each, exit 1 while one fits nothing", () => {
    const sha1 = createHash("sha1").update("abc").digest("hex");
    const both = run(["identify", sha1, "00".repeat(7)]);

    expect(both.code).toBe(1);
    expect(both.stderr).toBe("");
    expect(both.stdout).toMatch(
      new RegExp(
        `^"${sha1}"\\n20 bytes in hex\\. [^\\n]*\\nsha1: SHA-1, computable\\n[\\s\\S]*\\n\\n"${"00".repeat(7)}"\\n7 bytes in hex: nothing known here makes 7 bytes\\.\\n$`,
        "u",
      ),
    );
    expect(run(["identify", sha1, sha1]).code).toBe(0);
  });

  it("searches for several digests split by commas, exit 1 while one has no recipe", () => {
    const flags = ["alpha", "beta", "--joiners", '["-"]', "--cases", "as-is"];
    const both = run(["search", `${sha256("beta-alpha")},${sha256("alpha")}`, ...flags]);
    const one = run(["search", `${sha256("alpha")}, ${sha256("x")}`, ...flags]);

    expect(both).toEqual({
      code: 0,
      stderr: "Searching 64 hashes\nMATCH for 2 of 2 digests after 49 of 64 hashes\n",
      stdout: [
        `${sha256("beta-alpha")} MATCH`,
        'sha256 of the words "beta", "alpha" joined by "-", case as-is',
        'input "beta-alpha"',
        `${sha256("alpha")} MATCH`,
        'sha256 of the word "alpha", case as-is',
        'input "alpha"',
        "",
      ].join("\n"),
    });
    expect(one).toMatchObject({ code: 1 });
    expect(one.stdout).toBe(
      `${sha256("alpha")} MATCH\nsha256 of the word "alpha", case as-is\ninput "alpha"\n${sha256("x")} NO MATCH\n`,
    );
    expect(one.stderr).toMatch(
      /^Searching 64 hashes\nMATCH for 1 of 2 digests after 64 of 64 hashes\nCovered 1 to 2 of the words "alpha", "beta"; joiners "-"; cases as-is; algorithms sha256, /,
    );
  });

  it("searches for the words behind a digest, the recipe on stdout and the count on stderr", () => {
    const found = run([
      "search",
      sha256("beta-alpha"),
      "alpha",
      "beta",
      "--joiners",
      '["-"]',
      "--cases",
      "as-is",
      "--algorithms",
      "sha256",
    ]);
    const none = run([
      "search",
      sha256("x"),
      "alpha",
      "--algorithms",
      "sha256",
      "--cases",
      "lower",
    ]);
    const wrong = run(["search", sha256("x"), "alpha", "--algorithms", "sha256,md5"]);
    const missing = run(["search", sha256("x")]);
    const spaced = run(["search", sha256("a b"), "a b", "--joiners", '[" "]', "--cases", "as-is"]);

    expect(found).toEqual({
      code: 0,
      stderr: "Searching 4 hashes\nMATCH after 4 of 4 hashes\n",
      stdout: 'sha256 of the words "beta", "alpha" joined by "-", case as-is\ninput "beta-alpha"\n',
    });
    expect(none).toMatchObject({ code: 1, stdout: "" });
    expect(none.stderr).toMatch(
      /^Searching 1 hash\nNO MATCH in 1 hash\nCovered 1 of the words "alpha"/,
    );
    expect(wrong).toMatchObject({ code: 1, stdout: "" });
    expect(wrong.stderr).toContain("makes 16 bytes and the digest is 32");
    expect(missing).toMatchObject({ code: 1, stdout: "" });
    expect(missing.stderr).toBe("Invalid arguments: missing <WORDS...>\n");
    expect(spaced).toMatchObject({ code: 0 });
  });

  it("identifies a hash with the candidates on stdout and exits 1 when none fits", () => {
    const found = run(["identify", createHash("sha1").update("abc").digest("hex")]);
    const none = run(["identify", "00".repeat(7)]);

    expect(found).toEqual({
      code: 0,
      stderr: "20 bytes in hex. Candidates from the shape alone, most likely first:\n",
      stdout: [
        "sha1: SHA-1, computable",
        "ripemd160: RIPEMD-160, computable",
        "hash160: HASH160, computable",
        "sha0: SHA-0, computable",
        "haval: HAVAL (bits 160), computable, bits 160",
        "haval: HAVAL (passes 4, bits 160), computable, passes 4, bits 160",
        "haval: HAVAL (passes 5, bits 160), computable, passes 5, bits 160",
        "shake128: SHAKE128 (outputLength 20), computable, outputLength 20",
        "shake256: SHAKE256 (outputLength 20), computable, outputLength 20",
        "Any length: scrypt, pbkdf2, hkdf, evp-bytestokey, argon2id, argon2i, argon2d, with keyLength 20",
        "",
      ].join("\n"),
    });
    expect(none).toEqual({
      code: 1,
      stderr: "7 bytes in hex: nothing known here makes 7 bytes.\n",
      stdout: "",
    });
  });

  it("names a length mismatch with the flag that gives the expected length", () => {
    const haval256 = run(["haval", "abc", "--bits", "256"]).stdout.trim();
    const one = run(["verify", "haval", "abc", haval256]);
    const list = run(["verify", "sha256", "a", "b", createHash("md5").update("a").digest("hex")]);

    expect(one.code).toBe(1);
    expect(one.stdout.split("\n").at(-2)).toBe(
      "  lengths differ: expected is 32 bytes, haval gave 16; --bits 256 gives 32, hashes identify names the other algorithms that do",
    );
    expect(run(["verify", "haval", "abc", haval256, "--bits", "256"]).code).toBe(0);
    expect(JSON.parse(run(["verify", "haval", "abc", haval256, "--json"]).stdout)).toMatchObject({
      algorithm: "haval",
      digest: "9e40ed883fb63e985d299b40cda2b8f2",
      digestLength: 16,
      expected: haval256,
      expectedLength: 32,
      match: false,
    });
    expect(run(["verify", "scrypt", "pw", "00", "--salt", "00", "--n", "16"]).stdout).toContain(
      "; --key-length 1 gives 1,",
    );
    expect(run(["verify", "hkdf", "pw", "00".repeat(8161)]).stdout).toContain(
      "; hashes identify names the algorithms that give 8161",
    );
    expect(list.code).toBe(1);
    expect(list.stdout.split("\n")[2]).toBe(
      "lengths differ: expected is 16 bytes, sha256 gave 32; hashes identify names the algorithms that give 16",
    );
  });

  it("refuses an expected digest that is not valid in its encoding instead of a mismatch", () => {
    const prefixed = run(["verify", "sha256", "abc", `0x${sha256("abc")}`]);
    expect(prefixed.code).toBe(1);
    expect(prefixed.stdout).toBe("");
    expect(prefixed.stderr).toContain(
      "Invalid option expected=66 characters: must be hex digit pairs, without a 0x prefix",
    );
    const base64url = run(["verify", "sha256", "abc", "+/", "-e", "base64url"]);
    expect(base64url.stdout).toBe("");
    expect(base64url.stderr).toContain("Invalid option expected=2 characters: must be base64url");
    const mysql = run(["verify", "sha1", "password", "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19"]);
    expect(mysql.stderr).toContain(
      "; its prefix reads as mysql41: MySQL 4.1 PASSWORD(), SHA-1 of the SHA-1 bytes, computable as sha1, rounds 2, expected 2470c0c06dee42fd1618bb99005adca2ec9d1e19",
    );
    const htpasswd = "$2y$04$X2kfXDUfLpgiqo1O5Bq6z.EhPme.LvywDHaK1QMd12JWp.XkUnIo6";
    const base64 = run(["verify", "bcrypt", "ProbablyFine-2026", htpasswd, "-e", "base64"]);
    expect(base64.stderr).toContain("cost 4, expected GjRogANx0yFJcM3SOf34LYrAZmWpKq8=\n");
    expect(
      run([
        "verify",
        "sha1",
        "password",
        "2470c0c06dee42fd1618bb99005adca2ec9d1e19",
        "--rounds",
        "2",
      ]).stdout,
    ).toMatch(/^MATCH/);
  });

  it("reports the library's errors in one line with exit code 1", () => {
    const unknown = run(["sha999", "x"]);
    expect(unknown).toMatchObject({ code: 1, stdout: "" });
    expect(unknown.stderr).toMatch(/^Unknown algorithm: sha999\. Available: sha256, [^\n]*\n$/);
    expect(run(["hmac", "blake3", "m", "k"])).toMatchObject({
      code: 1,
      stderr: "Invalid option algorithm=blake3: has no HMAC mode\n",
    });
    const family = run(["algorithms", "--family", "nope"]);
    expect(family.code).toBe(1);
    expect(family.stderr).toMatch(/^Invalid option family=nope: use one of SHA, Keccak, /);
    expect(run(["algorithms", "--category", "SHA"]).code).toBe(1);
  });

  describe("refuses a flag or an argument the command does not take", () => {
    it.each([
      { flag: "--key", args: ["sha256", "abc", "--key", "secret"] },
      { flag: "--key", args: ["verify", "sha256", "abc", sha256("abc"), "--key", "x"] },
      { flag: "--salt", args: ["hmac", "sha256", "abc", "k", "--salt", "00"] },
      { flag: "-x", args: ["info", "sha256", "-x"] },
      { flag: "--bogus", args: ["search", sha256("x"), "x", "--bogus"] },
    ])("$flag in $args.0", ({ args, flag }) => {
      const refused = run(args);
      expect(refused).toMatchObject({ code: 1, stdout: "" });
      expect(refused.stderr).toMatch(
        new RegExp(`^Invalid arguments: unknown option "${flag}"; takes `, "u"),
      );
    });

    it("names the unknown flag without echoing its value", () => {
      const refused = run(["sha256", "abc", "--rounds", "2", "--typo=private-value"]);
      expect(refused).toMatchObject({ code: 1, stdout: "" });
      expect(refused.stderr).toMatch(/^Invalid arguments: unknown option "--typo"; takes /u);
      expect(refused.stderr).not.toContain("private-value");
    });

    it.each([
      ["extend", "sha256", "x", "y", "z", "1", "2"],
      ["info", "sha256", "md5"],
    ])("a positional too many for %s", (...args) => {
      const refused = run(args);
      expect(refused).toMatchObject({ code: 1, stdout: "" });
      expect(refused.stderr).toMatch(/^Invalid arguments: \d+ unexpected positional arguments?\n$/);
    });

    it.each(["hmac", "verify"])("%s with one positional short", (command) => {
      expect(run([command, "sha256", "only"])).toMatchObject({
        code: 1,
        stdout: "",
        stderr: "Invalid arguments at <INPUT...>: must not have fewer than 2 items\n",
      });
    });

    it("a camelCase flag, but hashes what follows `--`", () => {
      expect(run(["sha256", "--", "--key"]).stdout).toBe(`${sha256("--key")}\n`);
      expect(run(["sha256", "abc", "--inputEncoding", "utf8"]).code).toBe(1);
    });
  });

  it("passes every advertised option as a flag and refuses one the algorithm lacks", () => {
    expect(run(["murmur", "abc", "--variant", "2", "--seed", "2538058380"]).stdout).toBe(
      "1c94221b\n",
    );
    expect(run(["xxhash", "abc", "--seed", "1"]).stdout).toBe("bea9ca8199328908\n");
    // Reference: Python xxhash.xxh64(b"abc", seed=2**64 - 1).
    expect(run(["xxhash", "abc", "--seed", "18446744073709551615"]).stdout).toBe(
      "28306e589cc02176\n",
    );
    const scrypt = run([
      "scrypt",
      "pw",
      "--salt",
      "00112233",
      "--n",
      "1024",
      "--r",
      "1",
      "--p",
      "1",
      "--key-length",
      "16",
    ]);
    expect(scrypt.stdout).toBe(
      `${scryptSync("pw", Buffer.from("00112233", "hex"), 16, { N: 1024, r: 1, p: 1 }).toString("hex")}\n`,
    );
    const argon2 = run([
      "argon2d",
      "pw",
      "--salt",
      "0011223344556677",
      "--memory",
      "64",
      "--iterations",
      "1",
      "--parallelism",
      "1",
      "--associated-data",
      "ff",
    ]);
    expect(argon2.stdout).toBe(
      `${argon2Sync("argon2d", {
        message: "pw",
        nonce: Buffer.from("0011223344556677", "hex"),
        memory: 64,
        passes: 1,
        parallelism: 1,
        tagLength: 32,
        associatedData: Buffer.from("ff", "hex"),
      }).toString("hex")}\n`,
    );
    const twice = createHash("sha256").update(createHash("sha256").update("abc").digest("hex"));
    expect(run(["sha256", "abc", "--rounds", "2", "--chain", "hex"]).stdout).toBe(
      `${twice.digest("hex")}\n`,
    );
    /** RFC 6234 section 8.4, SHA-256 test 5: the five bits 01101. */
    const fiveBits = run(["sha256", "68", "--input-encoding", "hex", "--bit-length", "5"]);
    expect(fiveBits.stdout).toBe(
      "d6d3e02a31a84a8caa9718ed6c2057be09db45e7823eb5079ce7a573a3760f95\n",
    );
    expect(run(["sha256", "abc", "--salt", "deadbeef"])).toMatchObject({
      code: 1,
      stdout: "",
      stderr: "Invalid option salt=deadbeef: sha256 takes bitLength, rounds, chain\n",
    });
  });

  it("verifies a KDF digest only with its salt", () => {
    const digest = scryptSync("pw", Buffer.from("00", "hex"), 64, { N: 16384 }).toString("hex");
    expect(run(["verify", "scrypt", "pw", digest, "--salt", "00"])).toMatchObject({ code: 0 });
    expect(run(["verify", "scrypt", "pw", digest])).toMatchObject({
      code: 1,
      stderr: "Missing required option: salt (the one the expected digest was made with)\n",
    });
  });

  it("derives with HKDF from hex key material and verifies without a salt", () => {
    const ikm = "0b".repeat(22);
    const okm = Buffer.from(
      hkdfSync("sha256", Buffer.from(ikm, "hex"), "", Buffer.from("f0f1", "hex"), 42),
    ).toString("hex");
    const args = ["--input-encoding", "hex", "--info", "f0f1", "--key-length", "42"];

    expect(run(["hkdf", ikm, ...args])).toMatchObject({ code: 0, stdout: `${okm}\n`, stderr: "" });
    expect(run(["verify", "hkdf", ikm, okm, ...args])).toMatchObject({ code: 0 });
  });

  it("derives OpenSSL's key and IV by its C name, with the parameters on stderr", () => {
    const keyIv =
      "2435177f1410536baad2acc155c0f94783d58384573cb0f72157443606285d3ff96efc044e0f1613bf324245c95e7411";

    expect(
      run(["EVP_BytesToKey", "password", "--salt", "0102030405060708", "--digest", "sha256"]),
    ).toMatchObject({
      code: 0,
      stdout: `${keyIv}\n`,
      stderr: "digest sha256, iterations 1, keyLength 32, ivLength 16, salt 0102030405060708\n",
    });
    expect(
      run(["evp-bytestokey", "password", "--key-length", "16", "--iv-length", "0"]),
    ).toMatchObject({ code: 0, stdout: "5f4dcc3b5aa765d61d8327deb882cf99\n", stderr: "" });
  });

  it("lists one family or category and describes one algorithm", () => {
    const names = (args: readonly string[]): string[] =>
      run(["algorithms", ...args])
        .stdout.split("\n")
        .filter((line) => / \[/u.test(line))
        .map((line) => line.split(" ")[0] ?? "");
    expect(names(["-c", "password"])).toEqual([
      "scrypt",
      "pbkdf2",
      "evp-bytestokey",
      "argon2id",
      "argon2i",
      "argon2d",
      "bcrypt",
    ]);
    expect(names(["-f", "crc"])).toEqual(["crc32", "crc64", "crc24", "crc16-xmodem"]);
    expect(names(["-f", "SHA", "-c", "legacy"])).toEqual(["sha1", "sha0"]);
    expect(run(["info", "SHA3_256"]).stdout).toMatch(/^sha3-256 \[SHA, cryptographic\] 256-bit/u);
    expect(run([]).stdout).toBe(run(["algorithms"]).stdout);
  });

  it("exits quietly when the reader closes the pipe early", async () => {
    const child = spawn(process.execPath, ["src/cli.ts", "algorithms"], { env });
    child.stdout.destroy();
    let stderr = "";
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => {
      stderr += chunk;
    });
    const code = await new Promise((resolve) => child.on("close", resolve));
    expect({ code, stderr }).toEqual({ code: 0, stderr: "" });
  });
});

const root = fileURLToPath(new URL("..", import.meta.url));

/** Prints every module URL the child loaded to stderr as it exits. */
const recordLoads = `data:text/javascript,${encodeURIComponent(`
  import { registerHooks } from "node:module";
  const loaded = [];
  registerHooks({
    load(url, context, nextLoad) {
      loaded.push(url);
      return nextLoad(url, context);
    },
  });
  process.on("exit", () => process.stderr.write("\\nLOADED " + JSON.stringify(loaded) + "\\n"));
`)}`;

const initialize = `${JSON.stringify({
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "hashes-test", version: "1.0.0" },
  },
})}\n`;

/**
 * Runs `mcp` from a built bin, answers one initialize request and tells where the server came
 * from. stdin closes after the request, so the server exits on its own.
 * @param base - Package root the bin sits in.
 * @param extraEnv - Environment on top of the shared one.
 * @returns {{ code: number | null, from: string, name: string | undefined, stderr: string }} The
 * exit code, where the server came from, the server name from the reply and stderr.
 */
function serve(base: string, extraEnv: Readonly<Record<string, string>> = {}) {
  const { status, stderr, stdout } = spawnSync(
    process.execPath,
    ["--import", recordLoads, join(base, "dist/cli.mjs"), "mcp"],
    { encoding: "utf8", env: { ...env, ...extraEnv }, input: initialize, timeout: 20_000 },
  );
  const marker = stderr.lastIndexOf("\nLOADED ");
  const loaded: unknown = marker === -1 ? [] : JSON.parse(stderr.slice(marker + 8));
  const urls = Array.isArray(loaded) ? loaded.filter((url) => typeof url === "string") : [];
  const source = urls.includes(pathToFileURL(join(base, "src/mcp.ts")).href);
  const bundle = urls.includes(pathToFileURL(join(base, "dist/mcp.mjs")).href);
  let from: "bundle" | "source" | "unknown" = "unknown";
  if (source && !bundle) from = "source";
  if (bundle && !source) from = "bundle";
  const name = /"serverInfo":\{"name":"([^"]+)"/.exec(stdout)?.[1];
  return { code: status, from, name, stderr };
}

/**
 * A run that answered the initialize request.
 * @param from - Where the server has to come from.
 * @returns {{ code: number, from: string, name: string }} The fields `serve` has to match.
 */
function served(from: "bundle" | "source") {
  return { code: 0, from, name: "hashes" };
}

type Session = Readonly<{
  env?: Readonly<Record<string, string>>;
  mode?: "legacy" | Readonly<{ pin: string }>;
}>;

/**
 * Connects a client of one protocol era to `mcp` from the built bin.
 * @param session - Extra environment and the era the client asks for.
 * @returns {Promise<Client>} The connected client.
 */
async function connect(session: Session = {}): Promise<Client> {
  const client = new Client(
    { name: "hashes-test", version: "1.0.0" },
    { versionNegotiation: { mode: session.mode ?? "legacy" } },
  );
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [join(root, "dist/cli.mjs"), "mcp"],
      env: { ...env, ...session.env },
      stderr: "ignore",
    }),
  );
  return client;
}

/** Antigravity's opening: a 2026 discover, a bare notification, then a 2026 `tools/list`. */
const antigravityOpening = (() => {
  const meta = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": { name: "hashes-test", version: "1.0.0" },
    "io.modelcontextprotocol/clientCapabilities": { elicitation: { form: {} } },
  };
  return [
    { jsonrpc: "2.0", id: 1, method: "server/discover", params: { _meta: meta } },
    { jsonrpc: "2.0", method: "notifications/roots/list_changed", params: {} },
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: { _meta: meta } },
  ]
    .map((message) => `${JSON.stringify(message)}\n`)
    .join("");
})();

/**
 * Plays Antigravity's opening against the built bin.
 * @param extraEnv - Picks the bundle with `HASHES_DIST=1`.
 * @returns {Record<string, unknown> | undefined} The `result` of the answer with `id` 2.
 */
function antigravityToolsList(
  extraEnv: Readonly<Record<string, string>>,
): Record<string, unknown> | undefined {
  const { stdout } = spawnSync(process.execPath, [join(root, "dist/cli.mjs"), "mcp"], {
    encoding: "utf8",
    env: { ...env, ...extraEnv },
    input: antigravityOpening,
    timeout: 20_000,
  });
  for (const line of stdout.split("\n")) {
    if (line === "") continue;
    const answer = JSON.parse(line) as { id?: unknown; result?: Record<string, unknown> };
    if (answer.id === 2) return answer.result;
  }
  return undefined;
}

const builds = [
  { from: "source", env: {} },
  { from: "bundle", env: { HASHES_DIST: "1" } },
] as const;
const toolNames = [
  "hashes_compute",
  "hashes_compute_many",
  "hashes_hmac_compute",
  "hashes_hmac_compute_many",
  "hashes_verify",
  "hashes_verify_many",
  "hashes_digest_extend",
  "hashes_digest_identify",
  "hashes_digest_identify_many",
  "hashes_digest_search",
  "hashes_digest_search_many",
  "hashes_algorithms",
  "hashes_lookup",
];

// The `pnpm dev` stub in `dist` fails the bundle checks here on purpose; they want a real build.
describe.skipIf(!existsSync(join(root, "dist/cli.mjs")))("hashes mcp from the built bin", () => {
  it("serves the live source inside a checkout", () => {
    expect(serve(root)).toMatchObject(served("source"));
  });

  it("keeps the bundle under HASHES_DIST=1", () => {
    expect(serve(root, { HASHES_DIST: "1" })).toMatchObject(served("bundle"));
  });

  it.each(builds)("lets a client pinned to 2026 listen, from the $from", async (build) => {
    const client = await connect({ env: build.env, mode: { pin: "2026-07-28" } });
    try {
      expect(client.getNegotiatedProtocolVersion()).toBe("2026-07-28");
      const subscription = await client.listen({ toolsListChanged: true });
      expect((await client.listTools()).tools.map((tool) => tool.name)).toEqual(toolNames);
      await subscription.close();
    } finally {
      await client.close();
    }
  });

  it.each(builds)("still opens a 2025 client with initialize, from the $from", async (build) => {
    const client = await connect({ env: build.env });
    try {
      expect(client.getNegotiatedProtocolVersion()).toMatch(/^2025-/u);
      expect((await client.listTools()).tools.map((tool) => tool.name)).toEqual(toolNames);
    } finally {
      await client.close();
    }
  });

  it.each(builds)("keeps Antigravity on 2026 past a bare notification, from the $from", (build) => {
    expect(antigravityToolsList(build.env)).toMatchObject({ resultType: "complete" });
  });

  it("keeps the bundle when the package sits under node_modules", () => {
    // Node refuses to strip types there, so a copy that ships `src` still takes the bundle.
    const cache = join(root, "node_modules/.cache");
    mkdirSync(cache, { recursive: true });
    const nested = mkdtempSync(join(cache, "hashes-cli-"));
    try {
      for (const entry of ["dist", "src", "package.json"]) {
        cpSync(join(root, entry), join(nested, entry), { recursive: true });
      }
      expect(serve(nested)).toMatchObject(served("bundle"));
    } finally {
      rmSync(nested, { recursive: true, force: true });
    }
  });

  it("keeps the bundle in a package that ships no src", () => {
    const packaged = mkdtempSync(join(tmpdir(), "hashes-cli-"));
    try {
      for (const entry of ["dist", "extensions", "package.json"]) {
        cpSync(join(root, entry), join(packaged, entry), { recursive: true });
      }
      symlinkSync(join(root, "node_modules"), join(packaged, "node_modules"), "dir");
      expect(serve(packaged)).toMatchObject(served("bundle"));
    } finally {
      rmSync(packaged, { recursive: true, force: true });
    }
  });
});
