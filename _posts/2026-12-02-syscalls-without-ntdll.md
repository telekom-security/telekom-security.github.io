---
title: 'Syscalls Without ntdll: Hunting tprtdll.dll, the Side Door to the Kernel'
header: 'Syscalls Without ntdll: Hunting tprtdll.dll, the Side Door to the Kernel'
og_description: 'A Microsoft-signed Windows DLL carries a second complete syscall table that lets programs bypass hooks in ntdll.dll. In our tests, Defender and Falcon still recorded cross-process injection through it, and only the module load named the DLL. The report also includes hunting queries for both products.'
og_image: "/assets/images/syscalls-without-ntdll/fig00_heroimage.png"
tags: ['ThreatIntel']
author: Nico Thelen
---

Since Windows 11 24H2, `tprtdll.dll`, a Microsoft-signed system DLL, carries a second complete NT syscall table. Public proofs of concept use it to issue syscalls outside `ntdll.dll`, where some endpoint sensors place their hooks. In our tests, that did not hide cross-process injection: Microsoft Defender for Endpoint and CrowdStrike Falcon recorded the same injection events whether the syscalls came from `tprtdll.dll` or from `ntdll.dll`. Only the module load names the DLL, and each product reports it only with limits. This report explains the technique and what both products record, and provides hunting queries for both.

<!--more-->

## Key Takeaways

- Since Windows 11 24H2, the Microsoft-signed system DLL `tprtdll.dll` carries a second complete NT syscall table, with 489 stubs on our test hosts. Besides `ntdll.dll`, it was the only 64-bit system file we found with this table.
- A program can issue syscalls through it, bypassing the user-mode hooks that some sensors place in `ntdll.dll`.
- Cross-process injection stayed visible: Defender and Falcon recorded the same injection events, and Defender recorded the same alerts, whether the syscalls came from `tprtdll.dll` or from `ntdll.dll`. Self-injection left no memory or thread event in either product.
- Falcon added a bypass indicator in all 6 cross-process runs through `tprtdll.dll` and in none through `ntdll.dll`. We found no documentation for it, and it is not a reliable sign of the DLL.
- The only event that names the DLL is its module load, so hunt for the load, not the syscalls. Falcon reported only the first two loads after a boot, and Defender needed a custom data collection rule.
- The DLL has already moved beyond proofs of concept: we found two loaders from mid-2026 that reference it and that antivirus engines flag as malicious.

## Description

A program cannot allocate memory or start a thread on its own. It asks the Windows kernel through a system call, or syscall. The code that makes this request is only a few bytes long and is called a syscall stub: it loads the number of the requested service and switches to the kernel. Windows keeps these stubs in `ntdll.dll`, which is loaded into every process.

Some endpoint security products use this as a checkpoint. They overwrite the start of a stub in `ntdll.dll` so that each call first runs through the sensor's code, which is called a user-mode hook. A syscall issued from a stub somewhere else never passes that checkpoint, although the kernel receives the same request. We call the module whose stub issues a syscall the syscall origin. MITRE ATT&CK covers syscalls that avoid such hooks under [Native API (T1106)](https://attack.mitre.org/techniques/T1106/).

`tprtdll.dll` is a Microsoft-signed system file in the System32 folder of Windows 11. Since Windows 11 24H2, it contains its own copy of these stubs and exports some of them by name. So a program can issue syscalls outside `ntdll.dll` without any stub code of its own. The idea goes back to whokilleddb, who [showed it in August 2025](https://x.com/whokilleddb/status/1960247056922026471). On October 27, 2026, ivancabrera02 published the proof of concept [TrustedTwin](https://github.com/ivancabrera02/tprtdll-Injection), the public PoC in this report. It loads the DLL and uses it to allocate memory, change the memory's protection and create a thread, either in its own process (self-injection) or in another process (cross-process injection).

![Two paths to the same syscall: through the hooked stub in ntdll.dll or through the unhooked stub in tprtdll.dll](/assets/images/syscalls-without-ntdll/fig01_two_paths.png)

*Figure 1 - Two paths to the same syscall. In `ntdll.dll`, a sensor can overwrite the start of the stub and route the call through its own code first. The stub in `tprtdll.dll` is untouched. Both paths end in the same kernel function.*

The only vendor detection rule we found is Elastic's [API via Trusted App Runtime DLL](https://github.com/elastic/protections-artifacts/blob/main/behavior/rules/windows/defense_evasion_api_via_trusted_app_runtime_dll.toml). According to its rule text, it checks the call stack of memory API events and the origin of the memory. We did not test the rule. We found no publication that documents what Microsoft Defender for Endpoint and CrowdStrike Falcon record when a program uses the DLL.

## Contextual Information

We have not observed a campaign using `tprtdll.dll` and have no data on targeted regions or sectors. The technique has been public since August 2025:

- August 26, 2025: whokilleddb [shows the finding](https://x.com/whokilleddb/status/1960247056922026471) with a proof of concept calling `NtAllocateVirtualMemoryEx` through `tprtdll.dll`.
- August 29, 2025: The public red-team loader [KittyLoader](https://github.com/tlsbollei/KittyLoader) appears with the DLL.
- October 14, 2025: Elastic publishes [API via Trusted App Runtime DLL](https://github.com/elastic/protections-artifacts/blob/main/behavior/rules/windows/defense_evasion_api_via_trusted_app_runtime_dll.toml).
- June and July 2026: Two loaders that reference the DLL appear.
- October 27, 2026: [TrustedTwin](https://github.com/ivancabrera02/tprtdll-Injection) appears with self-injection and cross-process variants.
- November 17, 2026: According to its vendor, a Chinese-language loader builder that is not freely available lists "tprtdll injection" as a new feature and cites TrustedTwin.

We found the two loaders in December 2026 with the YARA rule in Appendix C: `loader.exe` in three builds from June 19, 2026, and `sentilen_crypt.exe` from July 7, 2026. Both name `tprtdll.dll` next to the native functions they work with, and antivirus engines flag them as malicious. We read only their strings and did not run them, so how they use the DLL is open. Their hashes are listed in Appendix D.

## Proof-of-Concept Environment

We used two virtual machines with Windows 11 Pro 26H2, build 26300.9974. One was onboarded to Microsoft Defender for Endpoint, the other ran CrowdStrike Falcon. The test programs ran as a normal user without elevated rights. Sensor versions and policy settings:

- **Microsoft Defender for Endpoint:** EDR sensor 10.8837.26060.2029. Real-time protection and behavior monitoring on, no attack surface reduction rules, EDR in block mode off.
- **CrowdStrike Falcon:** 8.10.21408.0, which updated itself to 8.11.21510.0 before the last runs. "Default" prevention policy, which actively prevents rather than only logging, with "Additional user mode data visibility" and "Enhanced DLL load visibility" on.

The two machines did not run with equivalent settings. Any alerting or blocking result is therefore an observation under these settings, not a verdict on either product, and it rests on one machine per product, one Windows build and a few runs per scenario.

We ran three scenarios, with the public PoC and with lab programs of our own, which we do not publish:

- **Self-injection:** The public PoC, built unchanged, runs its payload in its own process. A variant requests the memory as writable and executable (RWX) from the start instead of making it executable only after copying the payload.
- **Cross-process injection:** The public PoC places its payload in another process, here a harmless program of our own.
- **Control program:** The same cross-process injection, run by our own program either through `tprtdll.dll` (tprtdll mode) or through `ntdll.dll` (ntdll mode), everything else unchanged. A third mode (full tprtdll mode) also writes the payload through `tprtdll.dll`, which the public PoC and tprtdll mode do through `ntdll.dll`.

## Technical Analysis

### Anatomy of tprtdll.dll

On both test hosts, `tprtdll.dll` is the same file: version 10.0.26100.9974, a 64-bit DLL in System32 with a valid Microsoft signature and the file description "Trusted App Runtime". There is no 32-bit version in SysWOW64, and we found no Microsoft source that explains the DLL or its name. All findings in this section come from static analysis of the files.

Inside, it carries a second complete NT syscall table. Its code holds 489 syscall stubs for the same 489 syscall numbers as `ntdll.dll` on that host. The DLL exports only 18 of them. Exporting means listing a function by name so that any program can look it up. The public PoC does exactly that. The other stubs are still in the code, and a program can call them too, but it has to find their addresses itself. The export list therefore limits how convenient the DLL is to use, not what it can do. All 18 exported stubs match their counterparts in `ntdll.dll` in syscall number and bytes. Four of them handle virtual memory: `NtAllocateVirtualMemoryEx`, `ZwProtectVirtualMemory`, `ZwFreeVirtualMemory` and `ZwQueryVirtualMemory`. Nt and Zw are two name prefixes for the same stubs. The rest of its 164 exports are loader and runtime helper functions and Win32-style helpers such as `VirtualAlloc` and `CreateThread`.

The public PoC uses three exports: the stubs `NtAllocateVirtualMemoryEx` and `ZwProtectVirtualMemory`, and `RtlCreateUserThread`, an ordinary function that in turn calls the DLL's own `NtCreateThreadEx` stub. Among the unexported stubs are those for opening a process, accessing its memory and creating or redirecting threads: `NtOpenProcess`, `NtReadVirtualMemory`, `NtWriteVirtualMemory`, `NtCreateSection`, `NtMapViewOfSection`, `NtCreateThreadEx`, `NtQueueApcThread` and `NtSetContextThread`.

In the files we checked, these exports first appear in 10.0.26100.1 (Windows 11 24H2). The two older files, from the 22H2/23H2 releases, export only two functions. Because the three functions the public PoC looks up are missing there, we conclude from the files that it cannot work on those builds. The table groups the nine files we read:

| File version | Exports | Exported stubs | NT syscall stubs in the code |
|---|---:|---:|---|
| 10.0.22621.1578 and an older file without version information (22H2/23H2) | 2 | 0 | 72 |
| 10.0.26100.1, 10.0.26100.5074 and 10.0.26100.8246 (24H2, 25H2) | 164 | 18 | 488 |
| 10.0.26100.9549 and 10.0.26100.9974 (test hosts), 10.0.28000.1643 and 10.0.28000.3501 (26H1) | 164 | 18 | 489 |

We scanned 13,202 PE files under System32, SysWOW64 and SystemApps of a second Windows 11 system for syscall stubs. Among the 64-bit files, the full NT syscall table turned up only in `ntdll.dll` and `tprtdll.dll`, with 488 stubs each on that system.

Microsoft does not document what Windows uses the DLL for, but two traces point the same way. Besides the NT table, its code holds 26 unexported stubs whose syscall numbers match those in `iumdll.dll` on the scanned system. According to a [2018 BSI study of Virtual Secure Mode](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Cyber-Sicherheit/SiSyPHus/Workpackage6_Virtual_Secure_Mode.pdf?__blob=publicationFile&v=1), `iumdll.dll` is the system call interface between programs in Isolated User Mode and the secure kernel. Windows servicing data also lists `tprtdll.dll` in the same component as `iumdll.dll`. This suggests a runtime for an isolated class of processes, which we did not analyze further.

### Executing syscalls through tprtdll.dll

The public PoC loads `tprtdll.dll` with `LoadLibraryA` and looks up its three functions by name. A program that uses the DLL this way has to load it into its own process first. What matters for a sensor is the syscall origin of each injection step:

| Step | Call | Syscall origin |
|---|---|---|
| Allocate memory | `NtAllocateVirtualMemoryEx`, exported stub | `tprtdll.dll` |
| Write the payload, self-injection | A plain copy within the process | None, no syscall |
| Write the payload, cross-process | `WriteProcessMemory` from `kernel32.dll` | `ntdll.dll` |
| Make the memory executable | `ZwProtectVirtualMemory`, exported stub | `tprtdll.dll` |
| Start a thread | `RtlCreateUserThread`, exported function | `tprtdll.dll`, through an unexported stub |

So in cross-process injection, the public PoC moves three of its four steps to `tprtdll.dll`. The write is the exception: `WriteProcessMemory` ends in the `NtWriteVirtualMemory` stub of `ntdll.dll`. That is a choice of the PoC, not a limit of the DLL, whose code holds an unexported stub for writing as well. The full tprtdll mode of our control program calls that stub, so that all four steps come from `tprtdll.dll`.

To confirm the path at runtime, we recorded a self-injection run of the public PoC and a cross-process run of the control program in a kernel trace, which captures kernel events together with the call stack that led to them. In both runs, the allocation and the thread creation reached the kernel with `tprtdll.dll` on the stack (Figure 2).

![Kernel trace call stack of the thread creation, with the frames in tprtdll.dll marked](/assets/images/syscalls-without-ntdll/fig02_thread_create_stack.png)

*Figure 2 - Thread creation in a cross-process run, recorded in a kernel trace (Windows Performance Analyzer). Each row calls the one below it. The marked frames in `tprtdll.dll` end in its own `ZwCreateThreadEx` stub, the Zw name of `NtCreateThreadEx`. On the usual path, these frames would be in `ntdll.dll`.*

### User-mode hooks on the test hosts

We wrote a small program, which we call the hook check, to see whether there was a hook to bypass. It compares the first bytes of each function in `ntdll.dll` and `tprtdll.dll` in memory with the same bytes in the file on disk. If they differ, something has overwritten the function after loading. That is how the hooks described above work: the sensor overwrites the first bytes in memory, and the file on disk stays unchanged.

Under Defender, the hook check found no difference in either DLL. So `ntdll.dll` had no hook at the start of its functions that the path through `tprtdll.dll` could avoid.

Under Falcon, 32 syscall stubs in `ntdll.dll` carried a jump in place of the instruction that loads the syscall number (Figure 3). They included the stubs for allocating memory, changing its protection and writing to another process. The stub for creating a thread was unchanged, and so was every stub in `tprtdll.dll`. The public PoC therefore bypasses two hooks, on allocation and on the protection change. Its cross-process write still runs through the hooked stub in `ntdll.dll`, and only the full tprtdll mode of our control program avoids that hook as well.

![First bytes of the protection-change stub: a jump in ntdll.dll, the original instruction in tprtdll.dll](/assets/images/syscalls-without-ntdll/fig03_hook_bytes.png)

*Figure 3 - The first bytes of the protection-change stub on the Falcon host. In `ntdll.dll`, a jump (`E9`) has replaced the instruction that loads the syscall number (`B8 50 00 00 00`). In `tprtdll.dll`, the stub is unchanged.*

### Endpoint telemetry

What the two products recorded comes from exports of Defender Advanced Hunting and Falcon Advanced Event Search for the time window of each injection run. For some of the runs, we also checked alerts and detections in both portals. Every run completed and executed its payload, and neither product blocked any of them. The Defender host saw 9 injection runs, 4 cross-process and 5 self-injection, and the Falcon host 17, 9 cross-process and 8 self-injection.

#### Cross-process injection

Both products recorded the cross-process injection, and they recorded it the same way whichever DLL issued the syscalls. Under Defender, each run produced a `CreateRemoteThreadApiCall` event from the injecting process to the target and two alerts of severity Medium titled "A process was injected with potentially malicious code". In the two runs of the control program in tprtdll mode and ntdll mode, the `CreateRemoteThreadApiCall` events differ only in timestamps, identifiers and the mode argument on the command line.

Falcon recorded a `ProcessInjection` and an `InjectedThread` event in each run. In the two pairs of control program runs that we compared field by field, both modes produced these events with the same set of fields. For the runs we checked there, the Endpoint Detections view listed no detection.

No exported field of these events names `tprtdll.dll` or carries a call stack. What either sensor sees internally, the exports do not show.

![Defender device timeline of a cross-process injection with process chain, alerts and technique entries](/assets/images/syscalls-without-ntdll/fig04_defender_timeline.png)

*Figure 4 - Defender device timeline of a cross-process injection with the public PoC: the process chain from the PoC through the target program to the program its payload starts, the two injection alerts, and technique entries such as `RemoteCreateThreadProcessHollowing` and `ProcessRemoteCodeInjected`. Source: Microsoft Defender portal, times in UTC.*

#### Falcon's bypass indicator

Falcon recorded one event that the other runs did not have: an `AssociateIndicator` event named `UmppcBypassSuspected`, with the text "A process appears to have performed a system call by bypassing UMPPC hooks." We call it the bypass indicator. It appeared in all 6 cross-process runs through `tprtdll.dll` and in none of the 3 through `ntdll.dll`.

The indicator fits the hooks we found, but it is not a reliable sign of the DLL. It names neither the DLL nor a call stack, and it never showed up as a detection in the portal. For self-injection, it appeared only in the RWX variant. We also found it for a browser, a .NET maintenance task and an installer on other hosts in our tenant. Treat it as a lead, not as proof.

![Falcon events of a cross-process injection: module load, injection events and bypass indicator](/assets/images/syscalls-without-ntdll/fig05_falcon_event_chain.png)

*Figure 5 - Falcon events of a cross-process injection with the public PoC under sensor 8.10.21408.0, attached to their process chain: the module load of `tprtdll.dll` in the injecting process, the `ProcessInjection` and `InjectedThread` events toward the target, and two `AssociateIndicator` events, one for `Thread Injection` and one `UmppcBypassSuspected`. The `Relation` column is text the query generates, not a sensor field. Source: Falcon Advanced Event Search, times in UTC+1.*

#### Module load

The module load is the only recorded event that names `tprtdll.dll`, apart from the mode argument on our control program's own command line, and both products reported it only in part. Under Defender, the standard table `DeviceImageLoadEvents` showed the load in none of the 9 runs, although every run loads the DLL. A custom data collection rule for loads of `tprtdll.dll` (see Step 1) captured it in `DeviceCustomImageLoadEvents` in all 4 runs in which it was active. The rule does not apply retroactively.

Falcon reported the load as a `ClassifiedModuleLoad` event only for the first two processes that loaded the DLL after a boot or after resetting the virtual machine to a snapshot. We call the runs between two such resets a series: in each of seven series, only the first two starts produced the event. One series consisted of a single start, which gives 13 events for 17 starts. On a production host, that means the first two loads since the last boot. We observed this for `tprtdll.dll` on one host under two sensor versions, and it is not a documented rule of the sensor.

In the time windows we exported, no other process loaded the DLL, and none of the system files we searched contains its name. Whether legitimate software loads it elsewhere, we have not measured.

#### Self-injection

Under Defender, the self-injection runs we examined appear in the export with their process chain but without any memory or thread event from the PoC. Falcon shows the process chain, the module load at the first two starts of a series and, for the variant with an RWX allocation, the bypass indicator, but no memory or thread event either. We have no self-injection run through `ntdll.dll` for comparison, so this gap cannot be attributed to the syscall origin.

#### What changes when the origin switches

Under Defender, moving the injection steps to `tprtdll.dll` changed nothing in the exported events, whether three of the four steps moved or, in one run, all four. That is consistent with the hook check finding no hook to bypass there.

Under Falcon, the injection events stayed the same as well, and one signal was added, the bypass indicator. In the one run in full tprtdll mode, Falcon recorded its injection events although the write no longer passed the hook in `ntdll.dll`.

## Hunting Guidance

### Hypothesis

We assume an attacker with code execution on a Windows endpoint who loads `tprtdll.dll` and issues syscalls through it instead of `ntdll.dll`, for example to inject code as the public PoC does. The hunt looks for that load and checks for behavior that supports it.

### Scope

The hunt covers Windows 11 24H2 and later with Defender or Falcon. It targets the load of `tprtdll.dll`, not the syscalls issued through it, and has a limit in each product: Defender records the load only with a custom data collection rule deployed beforehand, and Falcon reported only the first two loads after each boot. Delivery, initial access and ways of using the DLL that we did not run are out of scope.

### Methodology

#### Step 1 - Make the load visible

Under Defender, the standard table `DeviceImageLoadEvents` missed the load in our runs. A [custom data collection rule](https://learn.microsoft.com/en-us/defender-endpoint/create-custom-data-collection-rules) with the action `ImageLoaded` and the condition `FileName` `Equals` `tprtdll.dll` records it in `DeviceCustomImageLoadEvents`. The rule needs Defender for Endpoint Plan 2 and a Microsoft Sentinel workspace.

Under Falcon, we set up no extra rule, and the sensor reported the load as a `ClassifiedModuleLoad` event, but in our tests only for the first two loads since the last boot. Our policy had "Enhanced DLL load visibility" on, and we did not test whether the event needs it.

#### Step 2 - Search for loads of tprtdll.dll

Under Defender, the first query in Appendix A searches `DeviceCustomImageLoadEvents`. Since the rule matches only the file name, a renamed copy does not show up. The second query searches the standard table. A hit there is useful, but an empty result rules nothing out.

Under Falcon, the first query in Appendix B matches `ClassifiedModuleLoad` on `FileName` `tprtdll.dll` or `OriginalFilename` `tprt.dll`. The second condition also finds a renamed copy, but this metadata does not prove that the file is the genuine DLL.

#### Step 3 - Assess a hit

A hit shows that a process loaded the DLL or a file that carries its name. It shows neither misuse nor the origin of any syscall. Check the loading process (path, signature, prevalence) and the DLL (path, hash, signature). A copy outside System32 stands out. We expect hits to be rare, because we know of no legitimate program that loads the DLL, but we have not measured how often it happens.

#### Step 4 - Back the hit with behavior

A hit carries more weight when the loading process also shows signs of injection. These signs appeared whichever DLL issued the syscalls, so they confirm an injection without tying it to `tprtdll.dll`. Under Defender, look for a `CreateRemoteThreadApiCall` in `DeviceEvents` whose `InitiatingProcessId` is the loading process, and for the alert "A process was injected with potentially malicious code". The third query in Appendix A joins the load with that event.

Under Falcon, look for `ProcessInjection` and `InjectedThread` events of the same process. In `ProcessInjection`, the injecting process is `ContextProcessId`. The bypass indicator, `AssociateIndicator` with `DetectName=UmppcBypassSuspected`, adds a second signal. The second query in Appendix B finds it, and the third classifies processes by load, indicator or both and shows whether the same process was the source of a `ProcessInjection` event. Our policy had "Additional user mode data visibility" on, which loads the sensor's user-mode DLL into processes, and we did not test whether the indicator needs it.

### In files

A program that loads the DLL by name, as the public PoC does, contains that name in its file. The YARA rule in Appendix C matches any PE file that contains `tprtdll`, except the DLL itself. It matched our four injection programs and, in a malware repository, the two loaders described above, but nothing in the system folders of a clean Windows 11 25H2. Expect false positives from software that carries lists of Windows system files, such as anti-cheat tools. The rule misses loaders that assemble or encrypt the name at runtime, and a match only shows that a file contains the DLL's name.

### Signals and their limits

The table sums up where to look for each signal, what it needs, where it fails and how often it appeared in our runs.

| Signal | Where to look | Needs | Limit | In our runs |
|---|---|---|---|---|
| Module load, Defender | `DeviceCustomImageLoadEvents` | Plan 2, Sentinel workspace, rule deployed beforehand | misses renamed copies | 4 of 4 runs with the rule; standard table 0 of 9 |
| Module load, Falcon | `ClassifiedModuleLoad` | "Enhanced DLL load visibility" was on | only the first two loads after a boot | 13 of 17 starts |
| Bypass indicator, Falcon | `AssociateIndicator` with `DetectName=UmppcBypassSuspected` | "Additional user mode data visibility" was on | not specific, also seen for ordinary software | cross-process 6 of 6 via `tprtdll.dll`, 0 of 3 via `ntdll.dll`; self-injection 2 of 8 |
| Injection | Defender: `CreateRemoteThreadApiCall` and the injection alert. Falcon: `ProcessInjection`, `InjectedThread` | nothing extra | cross-process only | every cross-process run, with either DLL |
| Name in files | YARA rule in Appendix C | access to the files | misses names built at runtime | our 4 programs and the 2 loaders |

## Indicators of Attack and MITRE ATT&CK Mapping

`tprtdll.dll` ships with Windows, so neither its name nor its hash is an indicator of compromise. The only file indicators in this report are the four builds of the two loaders, listed in Appendix D. The table maps the behavior from our runs to MITRE ATT&CK v20.1. No indicator stands on its own, and the injection row is not specific to the DLL. Falcon labels its bypass indicator `Tactic=Defense Evasion` and `Technique=Impair Defenses`, which we do not adopt, because none of our test programs modifies or disables a tool.

| Tactic (MITRE) | Technique | ID | Mapping | Behavioral Indicator |
|---|---|---|---|---|
| Execution | Native API | T1106 | The process loads `tprtdll.dll` to reach its syscall stubs | Defender: `DeviceCustomImageLoadEvents`. Falcon: `ClassifiedModuleLoad`. |
| Execution | Native API | T1106 | Syscalls run through stubs in `tprtdll.dll` instead of `ntdll.dll` | Falcon: `AssociateIndicator` with `DetectName=UmppcBypassSuspected`. |
| Stealth | Process Injection | T1055 | Cross-process injection only: the payload is written into another process and started there in a new thread | Defender: `CreateRemoteThreadApiCall` and the alert "A process was injected with potentially malicious code". Falcon: `ProcessInjection` and `InjectedThread`. |

## Recommendation and Conclusion

`tprtdll.dll` moves the syscall origin out of `ntdll.dll`. In each product, cross-process injection through `tprtdll.dll` produced the same events as through `ntdll.dll`, and in Defender the same alerts. No exported field names the origin. Only the module load points to the DLL, and each product reports that load with a limit of its own. An exported field with the call stack or the origin of the memory on memory or thread events would change this picture.

- **Make the load visible and hunt for it:** Under Defender, deploy the custom data collection rule now, since it does not apply retroactively. In both products, first learn which programs load the DLL in your environment (Steps 1 to 3, queries in Appendices A and B), because we know of no legitimate loaders. Do not block anything automatically until you have that baseline.

- **Keep relying on your injection detections:** Both products recorded cross-process injection the same way through `tprtdll.dll` as through `ntdll.dll`. Handle such events and alerts as before.

- **Treat Falcon's bypass indicator as a lead:** We found no documentation for it, and it does not name the DLL. Together with a load of `tprtdll.dll` in the same process, it is worth an investigation.

- **An empty result does not clear a host:** A missing load event means little, given the limits above. Self-injection left no memory or thread event of the PoC in either product's export.

This report was produced with AI assistance.

---

## Appendix A - Defender hunting queries (KQL)

We ran all queries in the appendices in our lab tenant. The first two queries belong to Step 2 of the Methodology, the third to Step 4. The first reads the table of a custom data collection rule with the action `ImageLoaded` and the condition `FileName` `Equals` `tprtdll.dll`, which has to be deployed before the load.

### Step 2 - Loads recorded by the custom data collection rule

```kql
// Loads of tprtdll.dll recorded by the custom data collection rule.
DeviceCustomImageLoadEvents
| where Timestamp > ago(30d)
| where FileName =~ "tprtdll.dll"
| order by Timestamp asc
```

### Step 2 - Loads in the standard table

```kql
// Loads of tprtdll.dll in the standard table. An empty result rules nothing out.
DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where FileName =~ "tprtdll.dll"
| project Timestamp, DeviceName, FileName, FolderPath, SHA256,
          InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine,
          InitiatingProcessId, InitiatingProcessParentFileName, InitiatingProcessAccountName
| order by Timestamp asc
```

### Step 4 - Load followed by a remote thread

```kql
// Load of tprtdll.dll followed by a CreateRemoteThreadApiCall of the same process within ten minutes.
let Loads = DeviceCustomImageLoadEvents
    | where Timestamp > ago(30d)
    | where FileName =~ "tprtdll.dll"
    | project LoadTime = Timestamp, DeviceId, DeviceName,
              LoaderPid = InitiatingProcessId,
              LoaderStart = InitiatingProcessCreationTime,
              LoaderFileName = InitiatingProcessFileName,
              LoaderCommandLine = InitiatingProcessCommandLine,
              DllFolderPath = FolderPath, DllSHA256 = SHA256;
Loads
| join kind=inner (
    DeviceEvents
    | where Timestamp > ago(30d)
    | where ActionType == "CreateRemoteThreadApiCall"
    | project ThreadTime = Timestamp, DeviceId,
              LoaderPid = InitiatingProcessId,
              LoaderStart = InitiatingProcessCreationTime,
              TargetFileName = FileName, TargetPid = ProcessId
  ) on DeviceId, LoaderPid, LoaderStart
| where ThreadTime between (LoadTime .. (LoadTime + 10m))
| project LoadTime, ThreadTime, DeviceName, LoaderFileName, LoaderCommandLine,
          TargetFileName, TargetPid, DllFolderPath, DllSHA256
| order by LoadTime asc
```

## Appendix B - Falcon hunting queries (CQL)

Field and event names are as in our lab tenant. The queries search all hosts in the time range chosen in the portal. We assume that Falcon reports the load because the file's internal name, `tprt.dll`, differs from its file name. A public community query reads 256 in `ModuleLoadTelemetryClassification` as this mismatch and 257 as the mismatch at the module's first load on the host. We found no CrowdStrike documentation of the values.

### Step 2 - Loads of tprtdll.dll

```
// Module loads of tprtdll.dll, including renamed copies.
#repo=base_sensor event_platform=Win
| #event_simpleName=ClassifiedModuleLoad
| FileName=/^tprtdll\.dll$/i OR OriginalFilename=/^tprt\.dll$/i
| select([@timestamp, aid, ComputerName, TargetProcessId, TargetImageFileName,
          FileName, OriginalFilename, ImageFileName, SHA256HashData,
          ModuleLoadTelemetryClassification, MappedFromUserMode, id])
```

### Step 4 - Bypass indicator with process context

```
// Bypass indicator (PatternId 459) with image, command line and parent of the process.
defineTable(
    query={
      #repo=base_sensor event_platform=Win
      | #event_simpleName=ProcessRollup2
      | format("%s:%s", field=[aid, TargetProcessId], as=ProcKey)
      | ProcImage := ImageFileName
      | ProcCommandLine := CommandLine
      | ProcParent := ParentBaseFileName
      | ProcSHA256 := SHA256HashData
    },
    name="procs",
    include=[ProcKey, ProcImage, ProcCommandLine, ProcParent, ProcSHA256]
  )
| #repo=base_sensor event_platform=Win
| #event_simpleName=AssociateIndicator
| PatternId=459
| format("%s:%s", field=[aid, TargetProcessId], as=ProcKey)
| match(table="procs", field=ProcKey, column=ProcKey,
        include=[ProcImage, ProcCommandLine, ProcParent, ProcSHA256], strict=false)
| select([@timestamp, aid, ComputerName, TargetProcessId,
          ProcImage, ProcCommandLine, ProcParent, ProcSHA256,
          DetectName, DetectDescription, PatternId, DetectSeverity, PatternDisposition, id])
```

### Step 4 - Triage view per process

```
// Per process: load of tprtdll.dll, bypass indicator (459) and injection as source (402).
// Tier: high = load and indicator, medium = load only, low = indicator only.
defineTable(
    query={
      #repo=base_sensor event_platform=Win
      | #event_simpleName=ProcessRollup2
      | format("%s:%s", field=[aid, TargetProcessId], as=ProcKey)
      | ProcImage := ImageFileName
      | ProcCommandLine := CommandLine
      | ProcParent := ParentBaseFileName
    },
    name="procs",
    include=[ProcKey, ProcImage, ProcCommandLine, ProcParent]
  )
| #repo=base_sensor event_platform=Win
| #event_simpleName=/^(ClassifiedModuleLoad|AssociateIndicator|ProcessInjection)$/
| case {
    #event_simpleName=ClassifiedModuleLoad
    (FileName=/^tprtdll\.dll$/i OR OriginalFilename=/^tprt\.dll$/i)
      | Signal := "tprtdll_load"
      | ProcId := TargetProcessId;
    #event_simpleName=AssociateIndicator PatternId=459
      | Signal := "umppc_bypass_459"
      | ProcId := TargetProcessId;
    #event_simpleName=ProcessInjection PatternId=402
      | Signal := "injection_source_402"
      | ProcId := ContextProcessId
  }
| ProcId=*
| groupBy(
    [aid, ProcId],
    function=[
      collect([Signal], separator=","),
      count(as=SignalEvents),
      min(@timestamp, as=FirstSeen),
      max(@timestamp, as=LastSeen)
    ],
    limit=max
  )
| Signal=/tprtdll_load|umppc_bypass_459/
| case {
    Signal=/tprtdll_load/ Signal=/umppc_bypass_459/ | Tier := "high";
    Signal=/tprtdll_load/ | Tier := "medium";
    Signal=/umppc_bypass_459/ | Tier := "low"
  }
| format("%s:%s", field=[aid, ProcId], as=ProcKey)
| match(table="procs", field=ProcKey, column=ProcKey,
        include=[ProcImage, ProcCommandLine, ProcParent], strict=false)
| select([FirstSeen, LastSeen, aid, ProcId, ProcImage, ProcCommandLine, ProcParent,
          Tier, Signal, SignalEvents])
```

## Appendix C - YARA rule

The rule excludes `tprtdll.dll` itself by its debug file name and its internal name. We tested it with YARA 4.6.0 as described under In files.

```yara
// Any PE other than the DLL itself that contains the string tprtdll.
rule HUNT_tprtdll_Name_In_Foreign_PE
{
    meta:
        description = "PE other than tprtdll.dll itself that contains the string tprtdll (broad hunting rule)"
        reference = "https://github.com/tlsbollei/KittyLoader"
        date = "2026-11-18"
        tlp = "CLEAR"
    strings:
        $dll_a = "tprtdll" ascii nocase
        $dll_w = "tprtdll" wide nocase
        $self_pdb = "tprtdll.pdb" ascii nocase
        $self_w = "tprt.dll" wide nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 30MB and
        any of ($dll*) and not any of ($self*)
}
```

## Appendix D - File indicators

The four loader builds are on VirusTotal. They are files that name the DLL, not confirmed uses of the technique.

| File | SHA-256 | Size | First submitted |
|---|---|---|---|
| `loader.exe` | `bdad0fd7babd934e352336eb742616fe8332bfcfa18b9ccd4a22a943da91cdcc` | 80,896 bytes | June 19, 2026 |
| `loader.exe` | `2dc4dcccfb9a2bc9e0a96f4dc69584eebd0dedaeb7acd071b349333f1bea36d2` | 78,848 bytes | June 19, 2026 |
| `loader.exe` | `1a288936195618900e565ebcb13387ec4ccb2d9c2f550111f134f9ea10aca0b0` | 86,016 bytes | June 19, 2026 |
| `sentilen_crypt.exe` | `c96ab74ea0bfa30a4e57fc2ce61f831f0554980def890d488423f742f347b471` | 713,216 bytes | July 7, 2026 |
