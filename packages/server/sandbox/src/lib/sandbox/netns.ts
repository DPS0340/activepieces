import { readFile, writeFile } from 'node:fs/promises'
import { isNil, tryCatch, tryCatchSync } from '@activepieces/core-utils'
import { spawnWithKill } from '../utils/exec'
import { sandboxCapacity } from './capacity'
import { SandboxLogger } from './types'

export function createEgressNetns(params: CreateParams): Promise<EgressNetns> {
    // Serialize every create/destroy for a given boxId across the whole process. The netns name,
    // veth pair and /30 subnet are derived from boxId ALONE, so two overlapping lifecycles for the
    // same box — e.g. an old runtime's teardown racing a reconnect's new runtime creating — would
    // otherwise collide on identically-named resources, and the stale teardown could delete the
    // replacement's namespace. The lock guarantees a teardown fully finishes before the next create
    // begins (and vice-versa), regardless of caller ordering.
    return serializePerBox(params.boxId, () => createEgressNetnsInner(params))
}

async function createEgressNetnsInner({ log, boxId, internalApiUrl, allowList }: CreateParams): Promise<EgressNetns> {
    await assertEgressCapabilities()

    const base = resolveEgressBaseSubnet()
    await assertNoSubnetOverlap({ log, base })
    const topology = buildTopology(boxId, base)

    // The engine (inside the box netns) calls the app API directly over HTTP for connections, files
    // and prop resolution. In a combined WORKER_AND_APP container that URL is host loopback
    // (127.0.0.1:PORT), which inside the netns is the namespace's OWN empty loopback — unreachable.
    // The app binds all interfaces, so it is reachable on the gateway veth IP; rewrite the loopback
    // callback URL host → gatewayHost and open that one host port to the box. A non-loopback callback
    // URL (standalone WORKER, app on another host) is left as-is and reaches the app via NAT egress.
    const callback = isNil(internalApiUrl) ? null : resolveCallbackRewrite({ internalApiUrl, gatewayHost: topology.gatewayHost })
    const allowCidrs = toKernelAllowCidrs(allowList ?? [])

    // Refuse to clobber a namespace that has LIVE processes in it. Every resource is named by boxId
    // alone, so two workers sharing the host netns (host-network mode, multiple workers per host) would
    // otherwise collide, and this box's preflight would delete a sibling worker's in-use namespace out
    // from under it. A namespace with running pids is either a live sibling or a not-yet-self-exited
    // orphan; fail closed rather than destroy it. (Our own box has not spawned yet at this point, so a
    // live pid here is never ours.)
    await assertNetnsNotInUse({ log, topology })

    // A stale netns/veth/iptables chain from an unclean shutdown makes the create steps
    // fail ("File exists" / "Chain already exists") and cascade into the rollback path.
    // Tear everything down best-effort first so a restart begins from a clean slate.
    await preflightCleanup({ log, topology })

    for (const command of buildCreateCommands(topology, { callbackPort: callback?.port, allowCidrs })) {
        const { error } = await tryCatch(() => runCommand(command))
        if (error) {
            log.error({ error: String(error), command: `${command.binary} ${command.args.join(' ')}` }, 'egress netns setup step failed; rolling back')
            await bestEffortDestroy({ log, topology })
            throw new EgressNetnsError(
                `Failed to create egress network namespace step "${command.binary} ${command.args.join(' ')}" — ` +
                'SANDBOX_PROCESS + STRICT requires CAP_NET_ADMIN (already granted by the privileged sandbox container), ' +
                `the iproute2 "ip" binary, and iptables in the worker image. ${error.message}`,
            )
        }
    }

    // Claim ownership of this box's (boxId-named, shared) resources. A later create for the same box
    // overwrites this entry, marking THIS instance stale — so its destroy() below becomes a no-op and
    // can never tear down the replacement's identically-named namespace.
    const owner = Symbol(`egress-box-${boxId}`)
    boxOwners.set(boxId, owner)

    log.info({ netnsName: topology.netnsName, gatewayHost: topology.gatewayHost, boxId, callbackApiUrl: callback?.url ?? null }, 'Egress network namespace created')
    return {
        netnsName: topology.netnsName,
        gatewayHost: topology.gatewayHost,
        callbackApiUrl: callback?.url ?? null,
        // Serialized per box AND ownership-checked: a teardown that has been superseded by a newer
        // create for the same box skips entirely, so it can never delete the replacement's resources.
        destroy: () => serializePerBox(boxId, async () => {
            if (boxOwners.get(boxId) !== owner) {
                log.debug({ boxId, netnsName: topology.netnsName }, 'Skipping egress teardown — superseded by a newer namespace for this box')
                return
            }
            boxOwners.delete(boxId)
            await guardedDestroy({ log, topology })
        }),
    }
}

function serializePerBox<T>(boxId: number, operation: () => Promise<T>): Promise<T> {
    const previous = boxOperationLocks.get(boxId) ?? Promise.resolve()
    const result = previous.then(operation, operation)
    boxOperationLocks.set(boxId, result.then(() => undefined, () => undefined))
    return result
}

async function bestEffortDestroy({ log, topology }: { log: SandboxLogger, topology: NetnsTopology }): Promise<void> {
    for (const command of buildDestroyCommands(topology)) {
        const { error } = await tryCatch(() => runCommand(command))
        if (error) {
            log.warn({ error: String(error), command: `${command.binary} ${command.args.join(' ')}` }, 'egress netns teardown command failed (best-effort)')
        }
    }
}

async function guardedDestroy({ log, topology }: { log: SandboxLogger, topology: NetnsTopology }): Promise<void> {
    // Live teardown: sever the box path FIRST, and only remove the host firewall rules if the path is
    // actually gone. If every sever step fails (e.g. `ip` unavailable) the box may still be able to
    // forward, so we LEAVE the FORWARD/INPUT/nat rules armed rather than open an unfiltered path.
    let severed = false
    for (const command of buildSeverCommands(topology)) {
        const { error } = await tryCatch(() => runCommand(command))
        if (isNil(error)) {
            severed = true
        }
        else {
            log.warn({ error: String(error), command: `${command.binary} ${command.args.join(' ')}` }, 'egress sever step failed (best-effort)')
        }
    }
    if (!severed) {
        log.error({ boxId: topology.boxId, netnsName: topology.netnsName }, 'Could not sever the egress path; LEAVING firewall rules armed (fail-closed) rather than exposing an unfiltered box')
        return
    }
    for (const command of buildFilterCleanupCommands(topology)) {
        const { error } = await tryCatch(() => runCommand(command))
        if (error) {
            log.warn({ error: String(error), command: `${command.binary} ${command.args.join(' ')}` }, 'egress filter cleanup command failed (best-effort)')
        }
    }
}

async function assertNetnsNotInUse({ log, topology }: { log: SandboxLogger, topology: NetnsTopology }): Promise<void> {
    const { data } = await tryCatch(() => spawnWithKill({ cmd: 'ip', args: ['netns', 'pids', topology.netnsName], timeoutMs: COMMAND_TIMEOUT_MS }))
    const pids = (data?.stdout ?? '').split('\n').map((line) => line.trim()).filter((line) => /^\d+$/.test(line))
    if (pids.length > 0) {
        log.error({ netnsName: topology.netnsName, pids }, 'Egress namespace already exists with live processes; refusing to reuse it')
        throw new EgressNetnsError(
            `network namespace ${topology.netnsName} is already in use by ${pids.length} live process(es) — another worker is likely ` +
            'sharing this host network namespace. Give each host-network worker a distinct AP_SANDBOX_EGRESS_SUBNET and box range, ' +
            'or run workers in separate network namespaces (the default for bridged containers).',
        )
    }
}

async function preflightCleanup({ log, topology }: { log: SandboxLogger, topology: NetnsTopology }): Promise<void> {
    for (const command of buildDestroyCommands(topology)) {
        const { error } = await tryCatch(() => runCommand(command))
        if (error) {
            log.debug({ error: String(error), command: `${command.binary} ${command.args.join(' ')}` }, 'egress netns preflight cleanup had no prior state (expected on fresh start)')
        }
    }
}

async function enableIpForwarding(): Promise<void> {
    // Packets from the box cross the veth into the host netns and must be forwarded out the uplink;
    // without ip_forward the kernel silently drops them and every public request from the sandbox
    // hangs. Enable it, then read it back and FAIL CLOSED if it is still off — a sandbox that cannot
    // forward has no working egress, and failing initialization loudly is far better than silently
    // timing out every outbound call.
    const forwardPath = '/proc/sys/net/ipv4/ip_forward'
    const { error: writeError } = await tryCatch(() => writeFile(forwardPath, '1'))
    const { data: current } = await tryCatch(() => readFile(forwardPath, 'utf8'))
    if (current?.trim() !== '1') {
        throw new EgressNetnsError(
            'IPv4 forwarding could not be enabled (net.ipv4.ip_forward != 1); the sandbox would have no working egress. ' +
            'Ensure the worker can write /proc/sys/net/ipv4/ip_forward (CAP_NET_ADMIN, not a read-only sysctl). ' +
            `${writeError ? writeError.message : ''}`,
        )
    }
}

export async function cleanupStaleEgress({ log }: { log: SandboxLogger }): Promise<void> {
    if (staleSwept) {
        return
    }
    staleSwept = true
    const boxIds = await inventoryStaleBoxIds()
    const base = resolveEgressBaseSubnet()
    for (const boxId of boxIds) {
        const topology = buildTopology(boxId, base)
        await serializePerBox(boxId, async () => {
            // Ownership MUST be checked inside the per-box lock: createEgressNetns records the owner
            // within its own locked section, so an in-flight create is either fully before this
            // callback (owner present → skip the live box) or fully after (nothing to sweep yet, the
            // create recreates cleanly). Checking outside the lock is a TOCTOU that deletes a box
            // whose create added the netns but had not yet recorded ownership.
            if (boxOwners.has(boxId)) {
                return
            }
            for (const command of buildDestroyCommands(topology)) {
                await tryCatch(() => runCommand(command))
            }
        })
    }
    if (boxIds.length > 0) {
        log.info({ boxIds }, 'Swept stale egress resources left by a previous worker process')
    }
}

async function inventoryStaleBoxIds(): Promise<number[]> {
    // A crash can leave a netns, a host veth, OR an iptables chain behind independently (e.g. a create
    // that failed after the chain but before the netns, or a teardown that removed the netns but whose
    // rule deletion failed). Inventorying only `ip netns list` misses the veth/chain-only leaks, so
    // union the boxIds seen across all three resource listings. Each source is best-effort.
    const ids = new Set<number>()
    const listings = await Promise.all([
        listCommand({ cmd: 'ip', args: ['netns', 'list'] }),
        listCommand({ cmd: 'ip', args: ['-o', 'link', 'show'] }),
        listCommand({ cmd: 'iptables', args: ['-S'] }),
        // The nat MASQUERADE rule references `ap-veth-h<box>`, so parseResourceBoxIds finds a NAT-only
        // leak (netns/veth/chain already gone) that the filter-table listing alone would miss.
        listCommand({ cmd: 'iptables', args: ['-t', 'nat', '-S'] }),
    ])
    for (const boxId of parseNetnsBoxIds(listings[0])) {
        ids.add(boxId)
    }
    for (const boxId of parseResourceBoxIds(listings.slice(1).join('\n'))) {
        ids.add(boxId)
    }
    return [...ids]
}

function parseNetnsBoxIds(listing: string): number[] {
    const ids = new Set<number>()
    for (const line of listing.split('\n')) {
        const match = line.match(/^ap-egress-(\d+)\b/)
        if (match) {
            ids.add(Number(match[1]))
        }
    }
    return [...ids]
}

function parseResourceBoxIds(listing: string): number[] {
    // Matches our veth (`ap-veth-h<box>`) and iptables chains (`AP_EG_FWD_<box>` / `AP_EG_IN_<box>`).
    const ids = new Set<number>()
    for (const match of listing.matchAll(/(?:ap-veth-h|AP_EG_FWD_|AP_EG_IN_)(\d+)\b/g)) {
        ids.add(Number(match[1]))
    }
    return [...ids]
}

async function listCommand(command: { cmd: string, args: string[] }): Promise<string> {
    const { data } = await tryCatch(() => spawnWithKill({ cmd: command.cmd, args: command.args, timeoutMs: COMMAND_TIMEOUT_MS }))
    return data?.stdout ?? ''
}

async function runCommand(command: NetnsCommand): Promise<void> {
    const { binary, args } = withXtablesWait(command)
    await spawnWithKill({ cmd: binary, args, timeoutMs: COMMAND_TIMEOUT_MS })
}

function withXtablesWait({ binary, args }: NetnsCommand): NetnsCommand {
    // Host iptables mutates tables shared by every box; concurrent invocations otherwise fail with
    // "another app is currently running" (xtables lock). `--wait 5` blocks up to 5s for the lock
    // instead. The in-netns ip6tables runs as `ip netns exec … ip6tables` (binary 'ip') against its
    // own namespace table — no cross-box contention — so it is left untouched.
    if (binary !== 'iptables') {
        return { binary, args }
    }
    return { binary, args: ['--wait', '5', ...args] }
}

function resolveCallbackRewrite({ internalApiUrl, gatewayHost }: { internalApiUrl: string, gatewayHost: string }): CallbackRewrite | null {
    const { data: parsed } = tryCatchSync(() => new URL(internalApiUrl))
    if (isNil(parsed) || !isLoopbackHostname(parsed.hostname)) {
        return null
    }
    const port = parsed.port !== '' ? Number(parsed.port) : defaultPortForProtocol(parsed.protocol)
    if (!Number.isInteger(port) || port <= 0 || port > 65535) {
        return null
    }
    parsed.hostname = gatewayHost
    return { port, url: parsed.toString() }
}

function isLoopbackHostname(hostname: string): boolean {
    const host = hostname.replace(/^\[|\]$/g, '')
    return host === 'localhost' || host === '::1' || host.startsWith('127.')
}

function toKernelAllowCidrs(allowList: string[]): string[] {
    // Only IPv4 literals / CIDRs can become static iptables `-d` rules. Hostname entries stay honored by
    // the in-process guard alone (a name has no fixed IP to pin), and IPv6 entries are moot — the box
    // has no v6 egress. Bare IPs are normalized to /32. Invalid entries are dropped, not fatal.
    const cidrs = allowList.map((entry) => parseIpv4Cidr(entry)).filter((cidr): cidr is string => !isNil(cidr))
    return [...new Set(cidrs)]
}

function parseIpv4Cidr(entry: string): string | null {
    const [ip, prefix, ...rest] = entry.trim().split('/')
    if (rest.length > 0) {
        return null
    }
    const octets = ip.split('.')
    if (octets.length !== 4 || !octets.every(isByte)) {
        return null
    }
    if (isNil(prefix)) {
        return `${ip}/32`
    }
    const bits = Number(prefix)
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) {
        return null
    }
    return `${ip}/${bits}`
}

function isByte(part: string): boolean {
    if (!/^\d{1,3}$/.test(part)) {
        return false
    }
    const value = Number(part)
    return value >= 0 && value <= 255
}

function defaultPortForProtocol(protocol: string): number {
    return protocol === 'https:' ? 443 : 80
}

function resolveEgressBaseSubnet(): EgressBaseSubnet {
    const raw = process.env['AP_SANDBOX_EGRESS_SUBNET']?.trim()
    if (isNil(raw) || raw === '') {
        return DEFAULT_EGRESS_SUBNET
    }
    const parsed = parseSlash16(raw)
    if (isNil(parsed)) {
        throw new EgressNetnsError(`AP_SANDBOX_EGRESS_SUBNET must be an IPv4 /16 like "10.255.0.0/16", got "${raw}"`)
    }
    return parsed
}

function parseSlash16(raw: string): EgressBaseSubnet | null {
    const [network, prefix] = raw.split('/')
    if (prefix !== '16') {
        return null
    }
    const octets = network.split('.')
    if (octets.length !== 4 || !octets.every(isByte) || octets[2] !== '0' || octets[3] !== '0') {
        return null
    }
    return { prefix: `${octets[0]}.${octets[1]}`, cidr: raw }
}

async function assertNoSubnetOverlap({ log, base }: { log: SandboxLogger, base: EgressBaseSubnet }): Promise<void> {
    // The egress pool is carved from base/16. If the host already routes that range (a VPC/overlay using
    // the same block), our veth /30s collide with real routes and the box's traffic misroutes silently.
    // Check ONCE, fail closed. Our own ap-veth-* addresses are excluded so we never flag ourselves.
    if (overlapChecked) {
        return
    }
    const { data: hostCidrs, error } = await tryCatch(() => listHostCidrs())
    if (!isNil(error) || isNil(hostCidrs)) {
        return
    }
    const ours = cidrToRange(base.cidr)
    const clash = isNil(ours) ? undefined : hostCidrs.find((cidr) => {
        const range = cidrToRange(cidr)
        return !isNil(range) && rangesOverlap(ours, range)
    })
    if (!isNil(clash)) {
        throw new EgressNetnsError(
            `egress subnet ${base.cidr} overlaps an existing host network (${clash}); the box's veth ` +
            'addresses would collide with real host routes. Set AP_SANDBOX_EGRESS_SUBNET to a free IPv4 /16.',
        )
    }
    overlapChecked = true
    log.debug({ egressSubnet: base.cidr }, 'Egress subnet does not overlap host networks')
}

async function listHostCidrs(): Promise<string[]> {
    const addr = await spawnWithKill({ cmd: 'ip', args: ['-o', '-4', 'addr', 'show'], timeoutMs: COMMAND_TIMEOUT_MS })
    const route = await spawnWithKill({ cmd: 'ip', args: ['-o', '-4', 'route', 'show'], timeoutMs: COMMAND_TIMEOUT_MS })
    return parseHostCidrs({ addrOutput: addr.stdout, routeOutput: route.stdout })
}

function parseHostCidrs({ addrOutput, routeOutput }: { addrOutput: string, routeOutput: string }): string[] {
    const cidrs = new Set<string>()
    for (const line of addrOutput.split('\n')) {
        // ap-veth-* are our own gateway addresses — exclude them so a stale veth never self-flags.
        if (/\bap-veth-/.test(line)) {
            continue
        }
        const match = line.match(/\binet\s+(\d+\.\d+\.\d+\.\d+\/\d+)/)
        if (match) {
            cidrs.add(match[1])
        }
    }
    for (const line of routeOutput.split('\n')) {
        if (/\bdev\s+ap-veth-/.test(line)) {
            continue
        }
        const match = line.match(/^(\d+\.\d+\.\d+\.\d+\/\d+)\b/)
        if (match) {
            cidrs.add(match[1])
        }
    }
    return [...cidrs]
}

function cidrToRange(cidr: string): [number, number] | null {
    const [ip, prefix] = cidr.split('/')
    const start = ipv4ToInt(ip)
    const bits = Number(prefix)
    if (isNil(start) || !Number.isInteger(bits) || bits < 0 || bits > 32) {
        return null
    }
    const size = 2 ** (32 - bits)
    const network = Math.floor(start / size) * size
    return [network, network + size - 1]
}

function ipv4ToInt(ip: string): number | null {
    const octets = ip.split('.')
    if (octets.length !== 4 || !octets.every(isByte)) {
        return null
    }
    return octets.reduce((acc, octet) => acc * 256 + Number(octet), 0)
}

function rangesOverlap(a: [number, number], b: [number, number]): boolean {
    return a[0] <= b[1] && b[0] <= a[1]
}

export async function assertEgressCapabilities(): Promise<void> {
    // The privileges + tooling STRICT egress needs (CAP_NET_ADMIN via the privileged sandbox container,
    // iproute2, iptables, ip6tables, a writable ip_forward sysctl). Exported so the worker can probe it
    // once at settings-load and fail LOUD before taking traffic, instead of dying on the first job.
    await assertBinaryAvailable({ binary: 'ip' })
    await assertBinaryAvailable({ binary: 'iptables' })
    await assertBinaryAvailable({ binary: 'ip6tables' })
    await enableIpForwarding()
}

async function assertBinaryAvailable({ binary }: { binary: string }): Promise<void> {
    const versionFlag = binary === 'ip' ? '-V' : '--version'
    const { error } = await tryCatch(() => spawnWithKill({ cmd: binary, args: [versionFlag], timeoutMs: COMMAND_TIMEOUT_MS }))
    if (error) {
        throw new EgressNetnsError(
            `"${binary}" binary not available. Install ${binary === 'ip' ? 'iproute2' : binary} in the worker image ` +
            `for network-namespace egress isolation in STRICT mode. ${error.message}`,
        )
    }
}

function buildTopology(boxId: number, base: EgressBaseSubnet = DEFAULT_EGRESS_SUBNET): NetnsTopology {
    // Each box gets its own /30 carved from base/16: network = boxId*4 (already /30-aligned),
    // gateway = network+1 (host side, hosts the WS-RPC), box = network+2 (inside the netns).
    const offset = boxId * 4
    if (offset + 3 > 0xffff) {
        throw new EgressNetnsError(`boxId ${boxId} is too large for the ${base.cidr} egress pool`)
    }
    const octet = (value: number): string => `${base.prefix}.${Math.floor(value / 256)}.${value % 256}`
    return {
        boxId,
        netnsName: `ap-egress-${boxId}`,
        vethHost: `ap-veth-h${boxId}`,
        vethBox: `ap-veth-b${boxId}`,
        subnetCidr: `${octet(offset)}/30`,
        gatewayHost: octet(offset + 1),
        boxHost: octet(offset + 2),
        chain: `AP_EG_FWD_${boxId}`,
        inChain: `AP_EG_IN_${boxId}`,
        rpcPort: sandboxCapacity.wsRpcPortForBox(boxId),
    }
}

function buildCreateCommands(t: NetnsTopology, options: BuildCreateOptions = {}): NetnsCommand[] {
    const { callbackPort, allowCidrs = [] } = options
    const ip = (...args: string[]): NetnsCommand => ({ binary: 'ip', args })
    const iptables = (...args: string[]): NetnsCommand => ({ binary: 'iptables', args })
    return [
        ip('netns', 'add', t.netnsName),
        ip('link', 'add', t.vethHost, 'type', 'veth', 'peer', 'name', t.vethBox),
        ip('link', 'set', t.vethBox, 'netns', t.netnsName),
        ip('addr', 'add', `${t.gatewayHost}/30`, 'dev', t.vethHost),
        ip('link', 'set', t.vethHost, 'up'),
        ip('netns', 'exec', t.netnsName, 'ip', 'addr', 'add', `${t.boxHost}/30`, 'dev', t.vethBox),
        ip('netns', 'exec', t.netnsName, 'ip', 'link', 'set', t.vethBox, 'up'),
        ip('netns', 'exec', t.netnsName, 'ip', 'link', 'set', 'lo', 'up'),
        ip('netns', 'exec', t.netnsName, 'ip', 'route', 'add', 'default', 'via', t.gatewayHost),
        ip('netns', 'exec', t.netnsName, 'ip6tables', '-A', 'OUTPUT', '-j', 'DROP'),
        // NAT the box's /30 out the real uplink (everything except back into its own veth). INSERT at
        // the top of nat POSTROUTING so a broad pre-existing MASQUERADE can't shadow it.
        iptables('-t', 'nat', '-I', 'POSTROUTING', '1', '-s', t.subnetCidr, '!', '-o', t.vethHost, '-j', 'MASQUERADE'),
        // Egress filter (order matters): return traffic → operator allow-list → blocked ranges → public.
        // The allow-list ACCEPTs sit ABOVE the REJECT block so an operator can intentionally reach an
        // internal host (e.g. a private DB) that BLOCKED_CIDRS would otherwise drop — matching what the
        // in-process ssrfGuard already permits for the same AP_SSRF_ALLOW_LIST entries.
        iptables('-N', t.chain),
        iptables('-A', t.chain, '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'),
        ...allowCidrs.map((cidr) => iptables('-A', t.chain, '-d', cidr, '-j', 'ACCEPT')),
        ...BLOCKED_CIDRS.map((cidr) => iptables('-A', t.chain, '-d', cidr, '-j', 'REJECT', '--reject-with', 'icmp-host-prohibited')),
        iptables('-A', t.chain, '-j', 'ACCEPT'),
        // Anti-spoof: DROP any packet from the box interface whose source is NOT the box's own /30. A
        // box with raw-socket capability inside its netns could otherwise emit a spoofed source that
        // skips the `-i veth -s subnet` egress jump below, falling through to the ambient FORWARD policy
        // and bypassing the REJECT chain entirely.
        iptables('-I', 'FORWARD', '1', '-i', t.vethHost, '!', '-s', t.subnetCidr, '-j', 'DROP'),
        // Reply packets (uplink -> box) never match the egress jump below and fall through to the
        // ambient FORWARD policy. On a host whose policy is DROP (Docker's default; its conntrack ACCEPT
        // is scoped to docker0, not our veth) replies are dropped and every connection hangs. Accept
        // established replies arriving on the box's veth, independent of the ambient policy.
        iptables('-I', 'FORWARD', '1', '-o', t.vethHost, '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'),
        // INSERT the jump at the TOP of FORWARD (not append): a pre-existing ACCEPT (Docker DOCKER-USER,
        // a CNI, an ops `-A FORWARD -j ACCEPT`) would otherwise let the box bypass the REJECT chain.
        // Pinned to the box interface + source so it only governs genuine box egress.
        iptables('-I', 'FORWARD', '1', '-i', t.vethHost, '-s', t.subnetCidr, '-j', t.chain),
        iptables('-N', t.inChain),
        iptables('-A', t.inChain, '-d', t.gatewayHost, '-p', 'tcp', '--dport', String(t.rpcPort), '-j', 'ACCEPT'),
        ...(isNil(callbackPort) ? [] : [iptables('-A', t.inChain, '-d', t.gatewayHost, '-p', 'tcp', '--dport', String(callbackPort), '-j', 'ACCEPT')]),
        iptables('-A', t.inChain, '-j', 'DROP'),
        iptables('-I', 'INPUT', '1', '-i', t.vethHost, '-j', t.inChain),
    ]
}

function buildSeverCommands(t: NetnsTopology): NetnsCommand[] {
    const ip = (...args: string[]): NetnsCommand => ({ binary: 'ip', args })
    // Sever the egress PATH: bring the host veth down and delete the netns + veth. Any one of these
    // succeeding means the box can no longer forward anywhere (no interface / no namespace).
    return [
        ip('link', 'set', t.vethHost, 'down'),
        ip('netns', 'del', t.netnsName),
        ip('link', 'del', t.vethHost),
    ]
}

function buildFilterCleanupCommands(t: NetnsTopology): NetnsCommand[] {
    const iptables = (...args: string[]): NetnsCommand => ({ binary: 'iptables', args })
    return [
        iptables('-D', 'INPUT', '-i', t.vethHost, '-j', t.inChain),
        iptables('-F', t.inChain),
        iptables('-X', t.inChain),
        iptables('-D', 'FORWARD', '-i', t.vethHost, '-s', t.subnetCidr, '-j', t.chain),
        iptables('-D', 'FORWARD', '-o', t.vethHost, '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'),
        iptables('-D', 'FORWARD', '-i', t.vethHost, '!', '-s', t.subnetCidr, '-j', 'DROP'),
        iptables('-F', t.chain),
        iptables('-X', t.chain),
        iptables('-t', 'nat', '-D', 'POSTROUTING', '-s', t.subnetCidr, '!', '-o', t.vethHost, '-j', 'MASQUERADE'),
    ]
}

function buildDestroyCommands(t: NetnsTopology): NetnsCommand[] {
    // Full sequence (sever then filter), used for best-effort cleanup where there is no live box to
    // protect (rollback, preflight, stale sweep). The LIVE teardown uses guardedDestroy instead.
    return [...buildSeverCommands(t), ...buildFilterCleanupCommands(t)]
}

export class EgressNetnsError extends Error {
    constructor(message: string) {
        super(message)
        this.name = 'EgressNetnsError'
    }
}

// Every IPv4 range that ssrfIpClassifier (ipaddr.js range() !== 'unicast') treats as blocked, expressed
// as static CIDRs the kernel can match. The in-process guard and this list MUST agree — a parity test
// (netns.test.ts) asserts ssrfIpClassifier.isBlockedIp is true for a representative address in each.
// IPv6 needs no entries: the box has no v6 address/route and ip6tables drops all v6 out of the netns.
const BLOCKED_CIDRS: readonly string[] = [
    '0.0.0.0/8',        // "this host" / current network — 0.0.0.0 can alias localhost on Linux
    '10.0.0.0/8',       // RFC1918 private
    '100.64.0.0/10',    // CGNAT (RFC6598), incl. Alibaba metadata 100.100.100.200
    '127.0.0.0/8',      // IPv4 loopback
    '169.254.0.0/16',   // link-local, incl. cloud metadata (169.254.169.254) and ECS creds (169.254.170.2)
    '172.16.0.0/12',    // RFC1918 private
    '192.0.0.0/24',     // IETF protocol assignments (RFC6890)
    '192.0.2.0/24',     // TEST-NET-1 (documentation)
    '192.88.99.0/24',   // 6to4 relay anycast (RFC3068)
    '192.168.0.0/16',   // RFC1918 private
    '198.18.0.0/15',    // benchmarking (RFC2544)
    '198.51.100.0/24',  // TEST-NET-2 (documentation)
    '203.0.113.0/24',   // TEST-NET-3 (documentation)
    '224.0.0.0/4',      // multicast (class D)
    '240.0.0.0/4',      // reserved / "future use", incl. 255.255.255.255 limited broadcast
]

export const egressNetnsInternals = {
    buildTopology,
    buildCreateCommands,
    buildDestroyCommands,
    serializePerBox,
    parseNetnsBoxIds,
    parseResourceBoxIds,
    resolveCallbackRewrite,
    toKernelAllowCidrs,
    withXtablesWait,
    parseSlash16,
    parseHostCidrs,
    cidrToRange,
    rangesOverlap,
    BLOCKED_CIDRS,
    resetStateForTests: (): void => {
        staleSwept = false
        overlapChecked = false
        boxOwners.clear()
        boxOperationLocks.clear()
    },
}

const COMMAND_TIMEOUT_MS = 5_000

const boxOperationLocks = new Map<number, Promise<unknown>>()

// Current owner (per create) of each boxId's shared resources. A newer create overwrites the entry,
// which is how a superseded teardown detects it must not touch the replacement's namespace.
const boxOwners = new Map<number, symbol>()

// The stale-resource sweep (leaks from a previous, crashed worker process) runs at most once.
let staleSwept = false

// The host-subnet overlap check depends only on the (process-constant) base subnet, so it runs once.
let overlapChecked = false

const DEFAULT_EGRESS_SUBNET: EgressBaseSubnet = { prefix: '10.255', cidr: '10.255.0.0/16' }

type EgressBaseSubnet = {
    // First two octets of the /16 (e.g. "10.255"); the low 16 bits are the per-box host part.
    prefix: string
    cidr: string
}

type NetnsCommand = {
    binary: string
    args: string[]
}

type NetnsTopology = {
    boxId: number
    netnsName: string
    vethHost: string
    vethBox: string
    subnetCidr: string
    gatewayHost: string
    boxHost: string
    chain: string
    inChain: string
    rpcPort: number
}

type CallbackRewrite = {
    port: number
    url: string
}

type BuildCreateOptions = {
    callbackPort?: number
    allowCidrs?: string[]
}

type CreateParams = {
    log: SandboxLogger
    boxId: number
    // The worker's internal app API URL. When it is host loopback (combined WORKER_AND_APP container)
    // it is rewritten to the gateway veth IP and that port is opened to the box; otherwise (remote app)
    // it is left untouched and the box reaches it via NAT egress. Absent → no callback rewrite.
    internalApiUrl?: string
    // Operator AP_SSRF_ALLOW_LIST entries. IPv4 literals/CIDRs among them are ACCEPTed in the egress
    // chain above the blocked-range REJECTs, so an intentionally-allowed internal host is reachable.
    allowList?: string[]
}

export type EgressNetns = {
    netnsName: string
    gatewayHost: string
    // The app callback URL the box should use instead of the loopback internalApiUrl, or null when no
    // rewrite is needed (remote app already reachable via NAT egress).
    callbackApiUrl: string | null
    destroy: () => Promise<void>
}
