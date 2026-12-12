// File This Create by AZT Service : https://discord.gg/RneWWcMvG2

import * as fs from "fs";
import * as path from "path";
import { fileURLToPath } from "url";
import { RC4Runtime } from "./rc4_runtime.ts";
import { R4Statics } from "./rc4_statics.ts";
import type { Checksum512State } from "./types.ts";
import { RuntimeProtection, type ProtectionOptions } from "./runtime_protection.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export class VMGenerator {
  private static cachedTemplate: string | null = null;

  private static loadTemplate(): string {
    if (this.cachedTemplate !== null) {
      return this.cachedTemplate;
    }
    const candidatePaths = [
      path.resolve(__dirname, "./lph_vm_template.lua"),
      path.resolve(__dirname, "./assets/lph_vm_template.lua"),
      path.resolve(__dirname, "../assets/lph_vm_template.lua"),
      path.resolve(process.cwd(), "server/azt/lph_vm_template.lua"),
      path.resolve(process.cwd(), "assets/lph_vm_template.lua")
    ];
    for (const p of candidatePaths) {
      if (fs.existsSync(p)) {
        this.cachedTemplate = fs.readFileSync(p, "utf8");
        return this.cachedTemplate;
      }
    }
    throw new Error("AZT_OBFUSCATOR VM template not found in assets/lph_vm_template.lua");
  }

  public static generateVM(
    lphPayload: string,
    checksum512: Checksum512State,
    options?: ProtectionOptions
  ): string {
    const template = this.loadTemplate();
    let k3Runtime = RC4Runtime.generateK3Runtime();

    // Inject the hidden anti-tamper / anti-hook / anti-dump layer into the K3
    // bootstrap; the guard lives in numeric table slots 129..136 and reuses the
    // existing k[126] error sink with byte-noise garbage output.
    const protection = RuntimeProtection.build({
      enableAntiTamper: options?.enableAntiTamper ?? true,
      enableAntiHook: options?.enableAntiHook ?? true,
      enableAntiDump: options?.enableAntiDump ?? true,
      enableAntiEnvlog: options?.enableAntiEnvlog ?? true,
      antiEnvlogMode: options?.antiEnvlogMode ?? 'full',
      payloadLength: lphPayload.length,
      payloadText: lphPayload,
      words32: checksum512.words32
    });
    if (protection.prelude.length > 0) {
      k3Runtime = k3Runtime.replace(
        "function(k)",
        "function(k)" + protection.prelude
      );
      for (const tick of protection.ticks) {
        k3Runtime = k3Runtime.split(tick.anchor).join(tick.anchor + tick.insert);
      }
    }

    const tWords = checksum512.words32.join(",");

    const body = template
      .replace("__AZT_N3_PAYLOAD__", () => lphPayload)
      .replace("__AZT_K3_RUNTIME__", () => k3Runtime)
      .replace("__AZT_T_CHECKSUM512__", () => tWords);
    return R4Statics.getStealthHeader() + "\n" + body;
  }
}
