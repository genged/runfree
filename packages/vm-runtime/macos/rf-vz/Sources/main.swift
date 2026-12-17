// rf-vz: Runfree's Virtualization.framework launcher for macOS on Apple
// Silicon (VM runtime plan phase M; spec §18, D14, D21, D29, D39, D40).
//
// One process per VM, spawned by projectd (D30) and signed with only
// com.apple.security.virtualization (no App Sandbox, spec O9). It builds one VZVirtualMachineConfiguration
// from its exact argv (Args.swift) and runs it until the guest stops:
//
//   boot loader   VZLinuxBootLoader: the uncompressed arm64 Image, the
//                 Runfree initramfs, the fixed command line (console=hvc0 ...)
//   CPU, memory   --cpus, --memory-mib (checked against the framework's limits)
//   console       VZVirtioConsoleDeviceSerialPortConfiguration -> guest hvc0;
//                 output to stdout or --console-log (Console.swift); no input
//   ports         one VZVirtioConsoleDeviceConfiguration with ports rf.ctl and
//                 rf.net (guest /dev/vport*p*, found by name as under QEMU),
//                 each bridged to its 0600 unix socket (Bridge.swift)
//   disks         VZVirtioBlockDeviceConfiguration per --disk, in order (the
//                 first is /dev/vda), ro or rw, serial as blockDeviceIdentifier
//   shares        VZVirtioFileSystemDeviceConfiguration per tag, with a
//                 VZMultipleDirectoryShare of its folders (D31: one tag)
//   entropy       VZVirtioEntropyDeviceConfiguration
//   balloon       VZVirtioTraditionalMemoryBalloonDeviceConfiguration
//   NOT present   network devices, vsock (VZVirtioSocketDevice), graphics,
//                 keyboard, pointing, audio, USB, clipboard, Rosetta
//
// Lifetime: the guest stopping ends the process (exit 0). A guest panic or
// reset is NOT a stop: with panic=-1 the framework boots the guest again
// (Mac spike M0). The host console watcher (console.ts GUEST_END) kills
// rf-vz on the panic, reset or power-off line instead;
// a framework error exits 1; SIGTERM or SIGINT stops the VM; the death of
// the parent (projectd) stops it too (a kqueue process watch, re-checked
// after arming). Exit 125: refused before anything started.
//
// `rf-vz clone` (Clone.swift) makes a session disk's APFS clone for the host
// side and exits; it starts no VM.
//
// `rf-vz lock` (Lock.swift) is the project daemon's single-instance lock: it
// takes the flock, spawns the holder (`rf-vz lock-holder`) and execs the daemon; it starts no VM. It
// runs before the umask and SIGPIPE changes below, so the daemon starts with
// the caller's.

import Darwin
import Foundation
import Virtualization

let argv = Array(CommandLine.arguments.dropFirst())
if argv.first == "lock" { lockMode(Array(argv.dropFirst())) }
if argv.first == "lock-holder" { lockHolderMode(Array(argv.dropFirst())) }

umask(0o077)
signal(SIGPIPE, SIG_IGN)

guard let mode = argv.first else { fail("usage: rf-vz boot ... | rf-vz clone <source> <target> | rf-vz lock <file> -- <command>...") }
switch mode {
case "boot": break
case "clone": clone(Array(argv.dropFirst()))
#if RF_VZ_SPIKE
case "probe": probe(Array(argv.dropFirst())) // spike builds only (Probe.swift, S10)
#endif
default: fail("unknown mode \(mode)")
}

let args = parseBoot(Array(argv.dropFirst()))

// ---------------------------------------------------------------- the configuration

let config = VZVirtualMachineConfiguration()
let mib: UInt64 = 1024 * 1024
let memory = UInt64(args.memoryMiB) * mib
guard memory >= VZVirtualMachineConfiguration.minimumAllowedMemorySize, memory <= VZVirtualMachineConfiguration.maximumAllowedMemorySize else {
    fail("--memory-mib \(args.memoryMiB) is outside this Mac's \(VZVirtualMachineConfiguration.minimumAllowedMemorySize / mib)...\(VZVirtualMachineConfiguration.maximumAllowedMemorySize / mib) MiB")
}
guard args.cpus >= VZVirtualMachineConfiguration.minimumAllowedCPUCount, args.cpus <= VZVirtualMachineConfiguration.maximumAllowedCPUCount else {
    fail("--cpus \(args.cpus) is outside this Mac's \(VZVirtualMachineConfiguration.minimumAllowedCPUCount)...\(VZVirtualMachineConfiguration.maximumAllowedCPUCount)")
}
config.memorySize = memory
config.cpuCount = args.cpus
config.platform = VZGenericPlatformConfiguration()

let bootLoader = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: args.kernel))
bootLoader.initialRamdiskURL = URL(fileURLWithPath: args.initrd)
bootLoader.commandLine = args.cmdline
config.bootLoader = bootLoader

// The boot console: guest hvc0, output only.
let consolePipe = Pipe()
let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
serial.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading: nil, fileHandleForWriting: consolePipe.fileHandleForWriting)
config.serialPorts = [serial]

// The two muxed ports.
let portDevice = VZVirtioConsoleDeviceConfiguration()
var bridges: [PortBridge] = []
// The bridges use raw fds; a released Pipe would close them.
var pipes: [Pipe] = [consolePipe]
for (index, port) in args.ports.enumerated() {
    let toGuest = Pipe()
    let fromGuest = Pipe()
    pipes += [toGuest, fromGuest]
    let pc = VZVirtioConsolePortConfiguration()
    pc.name = port.name
    pc.isConsole = false
    pc.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading: toGuest.fileHandleForReading, fileHandleForWriting: fromGuest.fileHandleForWriting)
    portDevice.ports[index] = pc
    bridges.append(PortBridge(name: port.name, path: port.path, toGuest: toGuest.fileHandleForWriting.fileDescriptor, fromGuest: fromGuest.fileHandleForReading.fileDescriptor))
}
config.consoleDevices = [portDevice]

var blockDevices: [VZStorageDeviceConfiguration] = []
for d in args.disks {
    do {
        let attachment = try VZDiskImageStorageDeviceAttachment(url: URL(fileURLWithPath: d.path), readOnly: d.readOnly)
        let blk = VZVirtioBlockDeviceConfiguration(attachment: attachment)
        if let s = d.serial {
            try VZVirtioBlockDeviceConfiguration.validateBlockDeviceIdentifier(s)
            blk.blockDeviceIdentifier = s
        }
        blockDevices.append(blk)
    } catch {
        fail("disk \(d.path): \(error.localizedDescription)")
    }
}
config.storageDevices = blockDevices

var shareDevices: [VZDirectorySharingDeviceConfiguration] = []
var tags: [String] = []
for s in args.shares where !tags.contains(s.tag) { tags.append(s.tag) }
for tag in tags {
    do {
        try VZVirtioFileSystemDeviceConfiguration.validateTag(tag)
    } catch {
        fail("share tag \(tag): \(error.localizedDescription)")
    }
    var dirs: [String: VZSharedDirectory] = [:]
    for s in args.shares where s.tag == tag {
        requireRealOwnFolder(s.path)
        dirs[s.name] = VZSharedDirectory(url: URL(fileURLWithPath: s.path, isDirectory: true), readOnly: s.readOnly)
    }
    let dev = VZVirtioFileSystemDeviceConfiguration(tag: tag)
    dev.share = VZMultipleDirectoryShare(directories: dirs)
    shareDevices.append(dev)
}
config.directorySharingDevices = shareDevices

config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
config.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]
// Stated, not defaulted: no network card and no vsock device, ever (D21).
config.networkDevices = []
config.socketDevices = []

do {
    try config.validate()
} catch {
    fail("the VM configuration is not valid: \(error.localizedDescription)")
}

// ---------------------------------------------------------------- run

// Sockets first: a bad VM folder refuses before the VM exists.
for b in bridges { b.bindOrFail() }
let console = ConsoleSink(readFd: consolePipe.fileHandleForReading.fileDescriptor, logPath: args.consoleLog)

final class Delegate: NSObject, VZVirtualMachineDelegate {
    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        exit(0)
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        FileHandle.standardError.write(Data("rf-vz: the VM stopped with an error: \(error.localizedDescription)\n".utf8))
        exit(1)
    }
}

let vm = VZVirtualMachine(configuration: config, queue: .main)
let delegate = Delegate()
vm.delegate = delegate

func stopAndExit() {
    // Force stop: the guest gets no say (VM stop is never a guest request, VM-CF-3).
    if vm.canStop {
        vm.stop { _ in exit(0) }
    } else {
        exit(0)
    }
    DispatchQueue.main.asyncAfter(deadline: .now() + 3) { exit(0) }
}

var sources: [DispatchSourceProtocol] = []
for sig in [SIGTERM, SIGINT, SIGHUP] {
    signal(sig, SIG_IGN)
    let s = DispatchSource.makeSignalSource(signal: sig, queue: .main)
    s.setEventHandler { stopAndExit() }
    s.resume()
    sources.append(s)
}
let parent = getppid()
let parentWatch = DispatchSource.makeProcessSource(identifier: parent, eventMask: .exit, queue: .main)
parentWatch.setEventHandler { stopAndExit() }
parentWatch.resume()
sources.append(parentWatch)
// Armed; a parent that already died is caught here. Parent 1 (launchd, or
// an orphan) has no owner to follow: projectd is always the parent (D30).
if getppid() != parent || parent == 1 { exit(0) }

console.start()
for b in bridges { b.start() }
vm.start { result in
    if case let .failure(error) = result {
        fail("the VM did not start: \(error.localizedDescription)", code: 1)
    }
}
dispatchMain()
