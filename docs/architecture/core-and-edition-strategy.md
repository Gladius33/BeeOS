# Bee OS — Core consolidation and edition strategy

**Status:** accepted product direction; architecture proposals and release names below are provisional until implementation and review.  
**Date:** 2026-11-30.  
**Scope:** roadmap after and alongside core engineering; no new implemented feature or security certification is implied.

## 1. One original core, several editions

Complete the existing engineering roadmap first. Bee OS is an original 64-bit OS, primarily Rust no_std and assembly, not a Linux distribution, Windows fork or reuse of an existing kernel. Keep one shared core: architecture-specific boot and hardware abstractions, memory, processes, scheduling, IPC, capabilities, drivers/services, storage, networking, recovery, native ABI support and the Triphylax security system. A holds immutable trusted references, B measures, C authorizes under policy and M independently enforces permissions using hardware. No component is its own verifier. All applicable P0 obligations in SECURITY_BACKLOG.json remain release gates. Optional AI, heterogeneous computing and distributed hardware never become mandatory dependencies.

Native Linux ELF and Windows PE/NT/Win32 compatibility remains the first secondary objective. Implement the necessary loader, syscall/API personalities, dynamic linking, threading, file/path semantics, process creation and service interfaces on Bee Core. Native means compatible binaries execute on the original core, not that a Linux or Windows VM is required. Architecture mismatch, unsupported APIs, proprietary dependencies and kernel-mode drivers remain explicit limits. Maintain a versioned compatibility matrix with representative applications and negative tests; do not promise every binary or Windows driver will work.

## 2. Completion and consolidation

| Gate | Deliverables and acceptance |
|---|---|
| G04–G08 | Complete existing core roadmap and applicable P0 requirements; retain optional features as optional. Keep the existing milestones and unresolved security obligations. |
| C01 | Consolidation: integrate separate lab witnesses into coherent runtime paths; remove unnecessary duplication and hardcoded lab assumptions; validate dynamic domains, exceptions, SMP, revocation, DMA and monitor boundaries; review unsafe Rust/assembly, threat model, boot chain, ABIs, memory ordering, device isolation, error handling and crash recovery. |
| C02 | First consolidated core baseline (working name Bee Core 1.0, version subject to review): reviewed release criteria, pinned toolchains, reproducible build instructions, SBOM, licenses, signed artifacts, rollback/recovery, regression and adversarial tests, QEMU and separately recorded qualified physical hardware tests. |
| E01 | Server: headless boot, minimal component profile, network and storage, SSH, encrypted storage, signed packages/updates, logs, remote administration and recovery. |
| E02/E03 | Desktop and Live: shared signed USB try/install image, interactive installer, graphics and desktop session, privacy profile, optional encrypted persistence, hardware compatibility matrix. First Desktop release must include try and install workflows. |
| E04 | Unified terminal and scripting: Bash and CMD-compatible modes, explicit interpreter selection, native binary launch, conformance suites. May advance earlier after ABI foundations, not a core security gate. |

No dates or release version numbers are promised. Server and Desktop can proceed in parallel once the consolidated core is accepted; Server is a sensible first product target because it does not depend on a full graphics stack. Desktop/Live share one installer and release train. Experimental developer images remain explicitly labeled as such. A green lab CI alone cannot close a P0 obligation or establish production readiness.

## 3. Modular installation and packaging

Provide signed installable packages and declarative profiles with versioned dependency manifests, capability requirements, integrity measurements and compatible core ABI versions. Resolve dependencies before writing to disk; show mandatory dependencies, disk space and changes; reject missing/conflicting/untrusted components. Support minimal Server, standard Server, minimal Desktop, standard Desktop, Live, recovery and custom profiles. The user can choose desktop, compatibility personalities, SSH server/client, optional services, development tools and optional AI/compute features. A minimal headless install must not require a graphical stack. A desktop may omit server services.

The installer must never allow omission of the security monitor, boot verification, required policy/guard services, storage/recovery prerequisites or other mandatory P0 dependencies. Optional compatibility subsystems may be disabled if not needed by selected packages. Runtime services should be individually isolated and receive least privilege. Feature selections must not produce uncontrolled kernel forks. Compile-time options are suitable for architecture/hardware support and deliberate minimal builds; prefer signed runtime packages for ordinary user choices. Test supported profile combinations, clean install, upgrade, removal, rollback and power-loss recovery. Provide interactive and unattended server installation, dry-run partition plans, explicit destructive-write confirmation, and accessible localized UI.

## 4. Desktop environment

Do not build an entire original desktop shell unless evidence justifies the cost. Prefer a neutral graphics/session platform: display and input drivers, GPU acceleration, a software rendering fallback, Wayland-compatible protocol support, compositor isolation, seats/session management, IPC/portals, audio, fonts, accessibility, clipboard and file dialogs. A desktop shell must not run with unrestricted kernel authority.

COSMIC (System76) is the preferred first feasibility candidate because of its Rust and Wayland-native design; GNOME (Mutter/GNOME Shell) is an alternative and an optional future user choice. Neither is selected irrevocably. Rust source alone does not establish portability: audit Linux-specific syscalls, DRM/KMS, input, session/seat management, D-Bus, GPU/Mesa, toolkit and library dependencies. Port or provide compatible interfaces in Bee OS, do not import Linux as its kernel. Prefer upstream contributions, small compatibility shims and reproducible dependency pins. Check every component's license and obligations independently (including copyleft, notices, source availability and redistribution rights). Benchmark RAM, boot, latency, GPU support, security boundary, accessibility, localization, maintenance and porting effort. Choose one supported desktop for the initial release; additional environments become installable choices after qualification. Maintain a basic recovery console independent of the GUI.

## 5. Live USB and privacy

Support x86-64 UEFI boot from a signed hybrid/USB image; firmware compatibility and Secure Boot enrollment strategy must be tested. Legacy BIOS support is optional subject to hardware demand. Offer at boot: Try Bee OS without installation, Install Bee OS, and explicit Privacy Live mode. Support normal installation to internal or external storage and a portable persistent USB mode. Live roots should be verified and read-only with RAM overlay where feasible. Privacy mode must be nonpersistent by default: no automatic internal-disk mounting, no host swap/hibernation, crash dumps or persistent logs, no automatic writes to the boot medium, and no default remote access or telemetry. The installer and explicit exports/mounts require distinct user authorization. Encrypted USB persistence is optional and clearly differentiated from nonpersistent operation; user can choose to retain selected data only. RAM constraints and emergency handling must be documented. Verify writes by comparing host/USB images before and after sessions; test reboot, network, graphics, install and accidental-write rejection on QEMU and real systems.

Privacy is not anonymity: firmware, peripherals, networks, remote services, memory remanence and compromised hardware are outside the default nonpersistence guarantee. Do not promise zero traces or protection against all surveillance. Threat model and limitations must be visible to the user. Anonymity-oriented networking would be a separate later opt-in feature, not silently enabled.

## 6. SSH and remote administration

Prefer a port of mature OpenSSH (or equivalent audited standards-compatible implementation) over a new cryptographic protocol. Provide native SSH client and server, SCP/SFTP, interoperable public-key authentication, host-key checking, PTY/session support, secure file permissions, optional hardware-backed authentication and configurable forwarding. Host keys are generated per installation, never cloned from a release image. Server profile can enable SSH explicitly; Desktop and privacy Live default to inbound SSH disabled. Prefer key-based authentication, disable direct root login by default, restrict administrative access and forwarded capabilities, isolate network-facing components, and support patching, key rotation, audit and recovery. Test Linux/Windows clients, SSH server interoperability, invalid credentials, host-key mismatch, privilege separation and forwarding restrictions. No SSH exposure before applicable P0 network/service isolation gates pass.

## 7. A single terminal, distinct command languages

Provide one terminal experience (console/GUI/remote PTY with consistent profiles) able to launch Bee native commands, GNU Bash and a CMD-compatible interpreter. Use explicit modes or profile commands, e.g. bash and cmd, with mode shown in the prompt. Route .sh via shebang/explicit Bash, .bat/.cmd via CMD semantics; never silently guess between conflicting grammars. Preserve quoting, variable expansion, exit status, redirection, pipeline semantics, path and drive mappings, encoding and batch control flow. A Linux binary and a Windows binary should be launchable from either shell when their required ABI is supported. A native port of Bash is preferred to rewriting its mature language; honor GPLv3-or-later obligations. CMD compatibility should be independently implemented against documented behavior and independently authored tests or use a legally distributable compatible implementation. Do not redistribute proprietary Microsoft cmd.exe without rights. Actual cmd.exe execution with a lawfully obtained copy is a separate compatibility test, not a distribution requirement. PowerShell is a distinct optional later target. Provide unambiguous shell selection for SSH, automation and GUI execution. Use conformance fixtures and mixed-language invocation tests. Never silently reinterpret destructive commands.

## 8. Disk encryption — LUKS2, not a new cipher

The intended candidate is LUKS2 (Linux Unified Key Setup version 2), an interoperable on-disk format, not a Linux kernel version. Cryptsetup is the reference userspace tooling; Linux dm-crypt is its usual kernel backend. Reuse the published format and audited cryptographic libraries, and evaluate a native port of cryptsetup or compatible userspace tooling connected to Bee Core's original block encryption service. Do not import Linux as the kernel or invent cryptographic primitives. A native backend must implement correct sector/tweak semantics, authenticated metadata handling, keyslot parsing and key lifecycle; audit any reused code and licenses. Start with a reviewed interoperable AES-XTS profile and Argon2id passphrase derivation where compatible, CSPRNG, keyslot management, recovery keys, header backup/restore and optional TPM2-assisted unlocking with explicit recovery path. XTS confidentiality alone does not authenticate data; integrity/authenticated-encryption profiles require separate design, interoperability and testing. Measure KDF costs and hardware acceleration. Never claim cryptographic review before it is performed.

Offer encryption at installation (recommended default for desktops and portable persistent media, selectable for servers with documented threat model), including root/data, swap and hibernation if supported. Unencrypted EFI boot metadata is normally necessary; authenticate the boot chain independently. Prevent leakage through logs/dumps/temporary files, ensure controlled key erasure and sleep/resume policy, and document unlocked-system limitations. Live nonpersistent mode needs no persistent volume; optional persistence must support encryption. Test Linux-created LUKS2 volume opening in Bee OS and vice versa, wrong credentials, corrupt headers, backup/recovery, interruption/power loss, upgrade and rollback. Do not present encryption as a substitute for secure boot, Triphylax or data integrity.

## 9. Upstream evaluation references

- COSMIC: https://system76.com/cosmic
- GNOME Mutter: https://gnome.pages.gitlab.gnome.org/mutter/
- GNU Bash: https://www.gnu.org/software/bash/
- Microsoft CMD documented behavior: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd
- OpenSSH: https://www.openssh.com/
- Cryptsetup/LUKS format and FAQ: https://gitlab.com/cryptsetup/cryptsetup
- LUKS2 introduction: https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/docs/v2.0.0-ReleaseNotes

These are candidates and reference materials, not adopted dependencies or a completed license audit.

## 10. Decision log and open questions

Product requirements: finish and consolidate core, common Server/Desktop/Live editions, try/install USB, selectable components, desktop choice over time, native Bash/CMD terminal support, SSH and disk encryption. Proposed defaults: Server first, COSMIC feasibility first with GNOME alternative, explicit shell modes, nonpersistent privacy profile, LUKS2 interoperability. Release names, desktop selection, hardware support matrix, installer partition defaults, filesystems, update policy and support lifecycle remain review decisions. The current G04 work continues unchanged; no optional product feature may distract from or weaken P0.

## 11. Optional subject-oriented programming research

The [G05B research plan](subject-oriented-programming.md) evaluates a typed Task × Subject model for policies, orchestration, package transactions, native ABI mediation and privacy profiles. A proposed Bee Subject Language is only a candidate front end to bounded validated rules; neither the language nor service declarations grant permissions. Triphylax and its independent monitor remain mandatory, regardless of research outcome. C01 records the adoption decision based on comparative security, cost and maintainability evidence. E01/E02/E03 may consume validated policies if adopted, and E04 may optionally expose subject-oriented automation without mixing Bash/CMD grammars. This research is not a prerequisite for the first editions.

## Synthèse française

Terminer la feuille de route du socle, puis consacrer une phase distincte à l'intégration, aux audits, aux tests adversariaux et à la qualification matérielle. Un seul noyau original et Triphylax communs aux éditions Server, Desktop et Live. La première édition Desktop doit permettre le démarrage USB pour essayer ou installer, avec profil confidentiel non persistant et persistance chiffrée facultative. Installation personnalisable, sécurité obligatoire non désactivable. COSMIC est le premier candidat à étudier, GNOME une alternative ; aucune adoption définitive avant étude de portabilité et licences. SSH natif via un projet mature, terminal unique avec modes Bash et CMD explicites, compatibilité binaire Linux/Windows sans noyau tiers. Chiffrement interopérable LUKS2 avec backend natif et bibliothèques éprouvées, sans inventer de cryptographie. Les noms et versions des éditions sont provisoires ; aucune garantie de production ne découle des tests actuels.
