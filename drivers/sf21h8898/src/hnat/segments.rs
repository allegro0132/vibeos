//! Identity translations for firewall-approved conversations between VLANs.
use super::*;
use crate::acl::V6Guard;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SegmentPeer {
    pub network: usize,
    pub port: u8,
    pub vid: u16,
    pub mac: [u8; 6],
    pub ip: [u8; 4],
    pub service: u16,
}

pub struct SegmentFlow {
    pub peers: [SegmentPeer; 2],
    pub udp: bool,
    pub meter: Meter,
}

pub struct SegmentEngine {
    engine: Engine,
    router: [u8; 6],
    pub flows: Vec<SegmentFlow>,
    interfaces: Vec<(u16, bool)>,
    next_sample: u64,
    vlan_count: u16,
}

impl SegmentEngine {
    pub fn start(router: [u8; 6], peers: [SegmentPeer; 2]) -> Result<Self, &'static str> {
        let a = peers[0];
        let mut other = router;
        other[5] ^= 0x80;
        let engine = Engine::start_ports(
            router,
            other,
            u32::from_be_bytes(a.ip),
            u32::from_be_bytes(a.ip),
            None,
            [[0; 3]; 2],
            0x2f,
            1500,
        )?;
        crate::acl::encapsulated(0x2f, [12, 16, 18, 20, 24, 26, 50, 22])?;
        // The routed interface selects the output VID, including when both
        // endpoints share one trunk or several LAN ports carry the same VID.
        se_table(14, 2, &[0x60])?;
        for port in 0..6 {
            se_table(12, port, &[0x27, 0, u32::from(port)])?;
        }
        // Packed WAN classifiers each identify one physical port and VID.
        for word in 0..5 {
            write(0x1800c0 + 4 * word, 0);
        }
        Ok(Self {
            engine,
            router,
            flows: Vec::new(),
            interfaces: Vec::new(),
            next_sample: 0,
            vlan_count: 0,
        })
    }

    fn interface(&mut self, vid: u16, outside: bool) -> Result<u32, &'static str> {
        if let Some(i) = self.interfaces.iter().position(|v| *v == (vid, outside)) {
            return Ok(2 + i as u32);
        }
        let i = self.interfaces.len() as u16;
        let intf = 2 + i;
        let value = (1u64 << 63)
            | (u64::from(outside) << 62)
            | (mac_num(self.router) << 12)
            | u64::from(vid);
        se_table(9, intf, &[value as u32, (value >> 32) as u32, 0, 0])?;
        // The common VID-zero MAC row terminates all router VIDs. VLAN
        // membership and the exact per-direction ingress ACL qualify delivery.
        if !self.interfaces.iter().any(|v| v.0 == vid) {
            self.vlan_count += 1;
            let row = self.vlan_count;
            for (id, entry) in [
                (4, 0x3fff_fc79u128 | (0x7f << 30) | (u128::from(vid) << 57)),
                (13, 0x00ff_fff1u128 | (0x7f << 51) | (u128::from(vid) << 78)),
            ] {
                se_table(
                    id,
                    row,
                    &[entry as u32, (entry >> 32) as u32, (entry >> 64) as u32],
                )?;
            }
            update(0x180008, (1 << 16) | (63 << 10), u32::from(row + 1) << 10);
            update(0x180010, 63 << 8, u32::from(row + 1) << 8);
        }
        self.interfaces.push((vid, outside));
        Ok(intf.into())
    }

    fn classify_return(slot: usize, peer: SegmentPeer) {
        let shift = 18 * slot % 32;
        let reg = 0x1800c0 + 4 * (18 * slot / 32);
        let entry = (1 << 17) | (u64::from(peer.vid) << 5) | u64::from(peer.port);
        let value = u64::from(read(reg)) | (u64::from(read(reg + 4)) << 32);
        let value = (value & !(0x3ffffu64 << shift)) | (entry << shift);
        write(reg, value as u32);
        write(reg + 4, (value >> 32) as u32);
    }

    pub fn install(
        &mut self,
        peers: [SegmentPeer; 2],
        udp: bool,
        mtu: u16,
    ) -> Result<bool, &'static str> {
        let slot = self.flows.len();
        if slot >= 7 || self.flows.iter().any(|f| f.peers == peers && f.udp == udp) {
            return Ok(false);
        }
        let [a, b] = peers;
        // A port/VID can be on only one side of the chip's NAT classifier.
        // Conversations with an incompatible orientation retain their software path.
        if self.flows.iter().any(|f| {
            [(a, f.peers[1]), (b, f.peers[0])]
                .iter()
                .any(|(x, y)| (x.port, x.vid) == (y.port, y.vid))
        }) {
            return Ok(false);
        }
        let flow = Flow {
            inside: u32::from_be_bytes(a.ip),
            outside: u32::from_be_bytes(a.ip),
            remote: u32::from_be_bytes(b.ip),
            sport: a.service,
            mapped: a.service,
            dport: b.service,
            udp,
        };
        let Some(snat) = HashPosition::free(flow, false)? else {
            return Ok(false);
        };
        let Some(dnat) = HashPosition::free(flow, true)? else {
            return Ok(false);
        };
        Engine::ports(0x2f, false)?;
        let inside_intf = self.interface(a.vid, false)?;
        let outside_intf = self.interface(b.vid, true)?;
        Self::classify_return(slot, b);
        let mut stations = [0; 2];
        for (i, p) in peers.iter().enumerate() {
            let known = self.flows.iter().position(|f| {
                (f.peers[i].mac, f.peers[i].vid, f.peers[i].port) == (p.mac, p.vid, p.port)
            });
            // The original slot owning this MAC remains live until the group is cleared.
            stations[i] = (4 + 2 * known.unwrap_or(slot) + i) as u16;
            if known.is_none() {
                mac_entry(stations[i], p.mac, p.port, false, p.vid)?;
            }
        }
        for bank in [8, 9] {
            table(bank, slot as u16, &[flow.inside])?;
        }
        write(8 + 4 * slot, flow.inside);
        let shift = 8 * (slot % 4);
        update(0x28 + 4 * (slot / 4), 255 << shift, 0x40 << shift);
        let (bank, index, identity) = ipv4_location(slot);
        let mut data = flow.entry(a.port);
        data[3] |= slot as u32 | (outside_intf << 22) | (inside_intf << 28);
        data[4] |= (inside_intf >> 4)
            | (u32::from(stations[0]) << 2)
            | (u32::from(stations[1]) << 13)
            | (1 << 28)
            | ((slot as u32) << 29);
        data[5] = (u32::from(b.port) << 15) | (u32::from(a.port) << 20);
        Meter::default().collect(slot);
        table(bank, index, &data)?;
        snat.set(index)?;
        dnat.set(index)?;
        for (i, p) in peers.iter().enumerate() {
            if flow.lookup(i == 1)? != Some(identity as u32) {
                return Err("inter-VLAN tuple lookup");
            }
            let other = peers[1 - i];
            let mut rule = V6Guard::ingress(p.port, self.router, Some(p.mac));
            rule.match_bits(137, 32, u32::from_be_bytes(p.ip));
            rule.match_bits(265, 32, u32::from_be_bytes(other.ip));
            rule.match_bits(436, 12, p.vid.into());
            rule.match_bits(425, 8, if udp { 17 } else { 6 });
            rule.ports(p.service, other.service);
            rule.slice(0, 0x8100, 0xffff);
            rule.slice(1, 0x0800, 0xffff);
            rule.slice(2, 0x4500, 0xff00);
            rule.slice(3, 0, !((1u16 << (mtu + 1).ilog2()) - 1));
            rule.slice(4, 0, 0xbfff);
            rule.slice(5, 0x4000, 0xc000);
            if !udp {
                rule.slice(6, 0x5010, 0xfff7);
            }
            rule.install(2 * slot + i)?;
        }
        self.flows.push(SegmentFlow {
            peers,
            udp,
            meter: Meter::default(),
        });
        Engine::ports(0x2f, true)?;
        Ok(true)
    }
    pub fn sample(&mut self, now: u64) {
        if now < self.next_sample {
            return;
        }
        self.next_sample = now.saturating_add(100);
        for (i, f) in self.flows.iter_mut().enumerate() {
            f.meter.collect(i);
        }
    }
    pub fn clear(&mut self) -> Result<(), &'static str> {
        self.engine.clear()?;
        for i in 0..2 {
            write(0x28 + 4 * i, 0);
        }
        for word in 0..5 {
            write(0x1800c0 + 4 * word, 0);
        }
        Ok(())
    }
}
