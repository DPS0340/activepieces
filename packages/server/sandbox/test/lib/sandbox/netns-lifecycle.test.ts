import { describe, it, expect, vi, beforeEach } from 'vitest'

const { spawnWithKillMock, writeFileMock, readFileMock } = vi.hoisted(() => ({
    spawnWithKillMock: vi.fn(),
    writeFileMock: vi.fn(),
    readFileMock: vi.fn(),
}))

vi.mock('../../../src/lib/utils/exec', () => ({
    spawnWithKill: spawnWithKillMock,
}))

vi.mock('node:fs/promises', () => ({
    writeFile: writeFileMock,
    readFile: readFileMock,
}))

import { createEgressNetns, cleanupStaleEgress, egressNetnsInternals } from '../../../src/lib/sandbox/netns'
import { SandboxLogger } from '../../../src/lib/sandbox/types'

function mkLog(): SandboxLogger {
    return { info: vi.fn(), debug: vi.fn(), error: vi.fn(), warn: vi.fn() }
}

function ranCommands(): string[] {
    return spawnWithKillMock.mock.calls.map(([o]) => `${o.cmd} ${o.args.join(' ')}`)
}

describe('createEgressNetns lifecycle', () => {
    beforeEach(() => {
        spawnWithKillMock.mockReset()
        writeFileMock.mockReset()
        readFileMock.mockReset()
        spawnWithKillMock.mockResolvedValue({ stdout: '', stderr: '' })
        writeFileMock.mockResolvedValue(undefined)
        readFileMock.mockResolvedValue('1') // ip_forward reads back as enabled
        egressNetnsInternals.resetStateForTests()
    })

    it('a create that is superseded by a newer create makes the stale handle.destroy() a no-op', async () => {
        const log = mkLog()
        const stale = await createEgressNetns({ log, boxId: 1 })
        const current = await createEgressNetns({ log, boxId: 1 }) // supersedes `stale`

        spawnWithKillMock.mockClear()
        await stale.destroy() // superseded owner → must NOT tear anything down
        expect(ranCommands()).toEqual([])

        await current.destroy() // current owner → tears the box down
        expect(ranCommands()).toContain('ip netns del ap-egress-1')
    })

    it('fails closed when ip_forward cannot be enabled', async () => {
        readFileMock.mockResolvedValue('0')
        await expect(createEgressNetns({ log: mkLog(), boxId: 8 })).rejects.toThrow(/forwarding could not be enabled/)
    })

    it('fails closed when a required binary is missing (probed before any resource is created)', async () => {
        spawnWithKillMock.mockImplementation((opts: { cmd: string, args: string[] }) =>
            opts.cmd === 'ip6tables' && opts.args.includes('--version')
                ? Promise.reject(new Error('not found'))
                : Promise.resolve({ stdout: '', stderr: '' }))
        await expect(createEgressNetns({ log: mkLog(), boxId: 9 })).rejects.toThrow(/ip6tables.*not available/)
        expect(ranCommands()).not.toContain('ip netns add ap-egress-9')
    })

    it('fails closed when the egress /16 overlaps a host network (before creating the netns)', async () => {
        spawnWithKillMock.mockImplementation((opts: { cmd: string, args: string[] }) => {
            if (opts.cmd === 'ip' && opts.args.join(' ') === '-o -4 addr show') {
                return Promise.resolve({ stdout: '2: eth0    inet 10.255.7.2/24 scope global eth0', stderr: '' })
            }
            return Promise.resolve({ stdout: '', stderr: '' })
        })
        await expect(createEgressNetns({ log: mkLog(), boxId: 5 })).rejects.toThrow(/overlaps an existing host network/)
        expect(ranCommands()).not.toContain('ip netns add ap-egress-5')
    })

    it('does NOT flag overlap against our own ap-veth addresses', async () => {
        spawnWithKillMock.mockImplementation((opts: { cmd: string, args: string[] }) => {
            if (opts.cmd === 'ip' && opts.args.join(' ') === '-o -4 addr show') {
                return Promise.resolve({ stdout: '9: ap-veth-h1    inet 10.255.0.5/30 scope global ap-veth-h1', stderr: '' })
            }
            return Promise.resolve({ stdout: '', stderr: '' })
        })
        await expect(createEgressNetns({ log: mkLog(), boxId: 1 })).resolves.toMatchObject({ netnsName: 'ap-egress-1' })
    })

    it('REFUSES to clobber a namespace that has live processes (host-network collision guard)', async () => {
        spawnWithKillMock.mockImplementation((opts: { cmd: string, args: string[] }) =>
            opts.cmd === 'ip' && opts.args.join(' ') === 'netns pids ap-egress-7'
                ? Promise.resolve({ stdout: '1234\n5678\n', stderr: '' })
                : Promise.resolve({ stdout: '', stderr: '' }))
        await expect(createEgressNetns({ log: mkLog(), boxId: 7 })).rejects.toThrow(/already in use by 2 live process/)
        expect(ranCommands()).not.toContain('ip netns del ap-egress-7')  // must NOT clobber
        expect(ranCommands()).not.toContain('ip netns add ap-egress-7')
    })

    it('LEAVES firewall rules armed when the teardown cannot sever the box path (fail-closed)', async () => {
        const log = mkLog()
        const handle = await createEgressNetns({ log, boxId: 4 })

        // Every sever step (veth down / netns del / veth del) now fails; the filter removals must be skipped.
        spawnWithKillMock.mockImplementation((opts: { cmd: string, args: string[] }) => {
            const cmd = `${opts.cmd} ${opts.args.join(' ')}`
            if (cmd === 'ip link set ap-veth-h4 down' || cmd === 'ip netns del ap-egress-4' || cmd === 'ip link del ap-veth-h4') {
                return Promise.reject(new Error('device busy'))
            }
            return Promise.resolve({ stdout: '', stderr: '' })
        })
        spawnWithKillMock.mockClear()

        await handle.destroy()
        const cmds = ranCommands()
        expect(cmds.some((c) => c.includes('iptables') && (c.includes(' -D ') || c.includes(' -F ') || c.includes(' -X ')))).toBe(false)
        expect(log.error).toHaveBeenCalled()
    })
})

describe('cleanupStaleEgress', () => {
    beforeEach(() => {
        spawnWithKillMock.mockReset()
        spawnWithKillMock.mockResolvedValue({ stdout: '', stderr: '' })
        writeFileMock.mockResolvedValue(undefined)
        readFileMock.mockResolvedValue('1')
        egressNetnsInternals.resetStateForTests()
    })

    it('reaps unowned stale namespaces, SKIPS a box owned by a live create, and runs once', async () => {
        const log = mkLog()
        await createEgressNetns({ log, boxId: 3 }) // live box → ownership recorded

        spawnWithKillMock.mockImplementation((opts: { cmd: string, args: string[] }) =>
            (opts.cmd === 'ip' && opts.args.join(' ') === 'netns list')
                ? Promise.resolve({ stdout: 'ap-egress-2 (id: 0)\nap-egress-3 (id: 1)\nother-ns', stderr: '' })
                : Promise.resolve({ stdout: '', stderr: '' }))
        spawnWithKillMock.mockClear()

        await cleanupStaleEgress({ log })
        const cmds = ranCommands()
        expect(cmds).toContain('ip netns del ap-egress-2')     // unowned → swept
        expect(cmds).not.toContain('ip netns del ap-egress-3') // live-owned → skipped (P1b TOCTOU fix)

        spawnWithKillMock.mockClear()
        await cleanupStaleEgress({ log }) // once-guard: subsequent calls do nothing
        expect(spawnWithKillMock).not.toHaveBeenCalled()
    })

    it('reaps a veth/chain-only leak that has NO netns (inventory across all three listings)', async () => {
        spawnWithKillMock.mockImplementation((opts: { cmd: string, args: string[] }) => {
            const cmd = `${opts.cmd} ${opts.args.join(' ')}`
            if (cmd === 'ip netns list') {
                return Promise.resolve({ stdout: '', stderr: '' }) // no netns at all
            }
            if (cmd === 'ip -o link show') {
                return Promise.resolve({ stdout: '9: ap-veth-h9@if8: <BROADCAST> mtu 1500', stderr: '' })
            }
            if (cmd === 'iptables -S') {
                return Promise.resolve({ stdout: '-N AP_EG_FWD_9\n-A AP_EG_IN_9 -j DROP', stderr: '' })
            }
            return Promise.resolve({ stdout: '', stderr: '' })
        })

        await cleanupStaleEgress({ log: mkLog() })
        const cmds = ranCommands()
        expect(cmds).toContain('ip link del ap-veth-h9')            // veth-only leak swept
        expect(cmds).toContain('iptables --wait 5 -X AP_EG_FWD_9')  // chain-only leak swept (--wait applied at run time)
    })

    it('reaps a NAT-only leak discovered from the nat table (nothing else left behind)', async () => {
        spawnWithKillMock.mockImplementation((opts: { cmd: string, args: string[] }) => {
            const cmd = `${opts.cmd} ${opts.args.join(' ')}`
            if (cmd === 'iptables -t nat -S') {
                return Promise.resolve({ stdout: '-A POSTROUTING -s 10.255.0.28/30 ! -o ap-veth-h7 -j MASQUERADE', stderr: '' })
            }
            return Promise.resolve({ stdout: '', stderr: '' }) // no netns, no veth, no filter chains
        })

        await cleanupStaleEgress({ log: mkLog() })
        expect(ranCommands()).toContain('iptables --wait 5 -t nat -D POSTROUTING -s 10.255.0.28/30 ! -o ap-veth-h7 -j MASQUERADE')
    })
})
