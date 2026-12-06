//! Ingress qualifiers and egress tag actions for routed Ethernet and PPPoE.
use super::{se_table, Engine};
use crate::acl::{self, V6Guard};

impl Engine {
    pub(super) fn same_tag_depth(tags: [u16; 6], ports: u8) -> bool {
        (0..6).all(|p| ports & (1 << p) == 0 || (tags[p] == 0) == (tags[4] == 0))
    }

    pub(super) fn vlan_offsets(tags: [u16; 6], ports: u8) -> [u32; 8] {
        if Self::same_tag_depth(tags, ports) {
            [12, 16, 18, 20, 24, 70, 50, 22]
        } else {
            [12, 14, 16, 18, 20, 24, 46, 50]
        }
    }

    pub(super) fn tag_egress(ports: u8, tags: [u16; 6]) -> Result<(), &'static str> {
        // EVACT_REPLACE2 selects the XLT entry's VID; action 1 strips tags.
        se_table(14, 0, &[0xa0])?;
        let members = u128::from(ports | (1 << 4) | (1 << 6));
        let mut count = 0;
        for p in (0..6).filter(|p| (ports | 1 << 4) & (1 << p) != 0) {
            let vid = u32::from(tags[p]);
            if vid == 0 {
                continue;
            }
            se_table(12, p as u16, &[7 | (vid << 28), vid >> 4, p as u32])?;
            if tags[..p].contains(&tags[p]) {
                continue;
            }
            count += 1;
            // The forwarding tables search only the configured prefix of RAM.
            for (table, entry) in [
                (4, 0x3fff_fc79 | (members << 30) | (u128::from(vid) << 57)),
                (13, 0x00ff_fff1 | (members << 51) | (u128::from(vid) << 78)),
            ] {
                se_table(
                    table,
                    count,
                    &[entry as u32, (entry >> 32) as u32, (entry >> 64) as u32],
                )?;
            }
        }
        super::update(0x180008, (1 << 16) | (63 << 10), u32::from(count + 1) << 10);
        super::update(0x180010, 63 << 8, u32::from(count + 1) << 8);
        Ok(())
    }

    pub(super) fn tagged_guards(
        ports: u8,
        tags: [u16; 6],
        prefix: [[u8; 3]; 2],
        router: [[u8; 6]; 2],
        mtu: u16,
    ) -> Result<(), &'static str> {
        acl::encapsulated(ports, Self::vlan_offsets(tags, ports))?;
        Self::tag_station(
            if ports.count_ones() == 1 { 3 } else { 13 },
            4,
            tags,
            ports,
            None,
            router[1],
            prefix[1],
            mtu,
        )?;
        if ports.count_ones() == 1 {
            Self::tag_station(
                1,
                ports.trailing_zeros() as u8,
                tags,
                ports,
                None,
                router[0],
                prefix[0],
                mtu,
            )?;
        }
        Ok(())
    }

    pub(super) fn tag_station(
        first: usize,
        port: u8,
        tags: [u16; 6],
        ports: u8,
        source: Option<([u8; 6], u32)>,
        dest: [u8; 6],
        prefix: [u8; 3],
        mtu: u16,
    ) -> Result<(), &'static str> {
        let vid = tags[usize::from(port)];
        let offsets = Self::vlan_offsets(tags, ports);
        let delta = if vid == 0 { 0 } else { 4 };
        for (i, proto) in [17u16, 6].into_iter().enumerate() {
            let mut g = V6Guard::ingress(port, dest, source.map(|s| s.0));
            if let Some((_, ip)) = source {
                g.match_bits(137, 32, ip);
            } else {
                g.match_bits(
                    145,
                    24,
                    u32::from_be_bytes([0, prefix[0], prefix[1], prefix[2]]),
                );
            }
            g.match_bits(436, 12, vid.into());
            g.match_bits(425, 8, u32::from(proto));
            let mut wire = |offset, value, mask| {
                let n = offsets
                    .iter()
                    .position(|&v| v == offset)
                    .expect("VLAN extractor offset");
                g.slice(n, value, mask);
            };
            if vid != 0 {
                wire(12, 0x8100, 0xffff);
            }
            wire(12 + delta, 0x0800, 0xffff);
            wire(14 + delta, 0x4500, 0xff00);
            wire(20 + delta, 0, 0xbfff);
            // The NAT host-mode TTL exception traps expiration on both sides.
            if mtu < 1500 {
                wire(16 + delta, 0, !((1u16 << (mtu + 1).ilog2()) - 1));
            }
            if proto == 6 {
                wire(46 + delta, 0x5010, 0xfff7);
            }
            g.install(first + i)?;
        }
        Ok(())
    }

    // Eight wire slices are shared by both directions and all active LANs.
    // On a native LAN and tagged WAN two adjacent header boundaries can
    // share slices, leaving room for both TCP data-offset/flags words.
    pub(super) fn ppp_offsets(tags: [u16; 6], ports: u8) -> ([u32; 8], bool) {
        if Self::native_to_tagged_ppp(tags, ports) {
            return ([13, 16, 18, 20, 22, 25, 46, 58], true);
        }
        let w = if tags[4] != 0 { 4 } else { 0 };
        let mut offsets = [0; 8];
        let mut n = 0;
        for p in (0..6).filter(|&p| ports & (1 << p) != 0) {
            let l = if tags[p] != 0 { 4 } else { 0 };
            for pos in [
                12 + l,
                14 + l,
                16 + l,
                20 + l,
                22 + l,
                12 + w,
                14 + w,
                16 + w,
                18 + w,
                20 + w,
                22 + w,
            ] {
                if !offsets[..n].contains(&pos) {
                    offsets[n] = pos;
                    n += 1;
                }
            }
        }
        let l = if tags[ports.trailing_zeros() as usize] != 0 {
            4
        } else {
            0
        };
        let tcp = n + 2 <= offsets.len();
        if tcp {
            offsets[n] = 46 + l;
            offsets[n + 1] = 54 + w;
        }
        (offsets, tcp)
    }

    fn native_to_tagged_ppp(tags: [u16; 6], ports: u8) -> bool {
        tags[4] != 0 && (0..6).all(|p| ports & (1 << p) == 0 || tags[p] == 0)
    }

    pub fn ppp_station_guard(
        &mut self,
        port: u8,
        mac: [u8; 6],
        ip: u32,
        length: u16,
        id: u16,
        peer: [u8; 6],
        udp: bool,
    ) -> Result<bool, &'static str> {
        if self.host_terminated {return Ok(false);}
        if !self.multiple_lans() && self.tags == [0; 6] {
            self.ppp_guard(length, id, peer, udp)?;
            return Ok(self.lengths.contains(&Some((length, udp))));
        }
        let identity = (port, mac, ip, length, udp);
        if self.ppp_clients.contains(&Some(identity)) {
            return Ok(true);
        }
        let free = self
            .ppp_clients
            .iter()
            .position(Option::is_none)
            .or_else(|| {
                self.ppp_clients.iter().position(|slot| {
                    slot.is_some_and(|(p, mac, ip, _, udp)| {
                        !self.entries.iter().flatten().any(|b| {
                            b.inside_port == p
                                && b.inside_mac == mac
                                && b.flow.inside == ip
                                && b.flow.udp == udp
                        })
                    })
                })
            });
        let Some(i) = free else {
            return Ok(false);
        };
        let (offsets, tcp) = Self::ppp_offsets(self.tags, self.lan_mask);
        if !udp && !tcp {
            return Ok(false);
        }
        let mut lan = V6Guard::ingress(port, self.router_macs[0], Some(mac));
        let mut wan = V6Guard::ingress(4, self.router_macs[1], Some(peer));
        let lvid = self.tags[usize::from(port)];
        let wvid = self.tags[4];
        lan.match_bits(436, 12, lvid.into());
        wan.match_bits(436, 12, wvid.into());
        lan.match_bits(137, 32, ip);
        wan.match_bits(29, 2, if udp { 1 } else { 0 });
        let asymmetric = Self::native_to_tagged_ppp(self.tags, self.lan_mask);
        if asymmetric {
            // Require the parser to recognise the inner IP transport as well as
            // the wire PPP protocol suffix, IPv4 header shape and PPP session.
            for rule in [&mut lan, &mut wan] {
                rule.match_bits(425, 8, if udp { 17 } else { 6 });
            }
        }
        for (out, rule, delta) in [
            (false, &mut lan, if lvid == 0 { 0u32 } else { 4 }),
            (true, &mut wan, if wvid == 0 { 0u32 } else { 4 }),
        ] {
            let mut wire = |pos: u32, value, mask| {
                let n = offsets
                    .iter()
                    .position(|&v| v == pos + delta)
                    .expect("PPPoE extractor offset");
                rule.slice(n, value, mask);
            };
            if out {
                wire(12, 0x8864, 0xffff);
                wire(14, 0x1100, 0xffff);
                wire(16, id, 0xffff);
                wire(18, length + 2, 0xffff);
                if asymmetric {
                    wire(21, 0x2145, 0xffff);
                } else {
                    wire(20, 0x0021, 0xffff);
                    wire(22, 0x4500, 0xff00);
                }
                if !udp {
                    wire(54, 0x5010, 0xfff7);
                }
            } else {
                if asymmetric {
                    wire(13, 0x0045, 0xffff);
                } else {
                    wire(12, 0x0800, 0xffff);
                    wire(14, 0x4500, 0xff00);
                }
                wire(16, length, 0xffff);
                wire(20, 0, 0xbfff);
                wire(22, 0x4000 | if udp { 17 } else { 6 }, 0xc0ff);
                if !udp {
                    wire(46, 0x5010, 0xfff7);
                }
            }
        }
        lan.install(2 * i)?;
        wan.install(2 * i + 1)?;
        self.ppp_clients[i] = Some(identity);
        Ok(true)
    }
}
