//! IPv6 uses both internal NAPT banks at the same row. The router-address
//! entry holds the inside IPv6 address unchanged for routed connections.
use super::{hash_key, read, table, wait, write, NAT};

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Flow {
    pub inside: [u8; 16],
    pub remote: [u8; 16],
    pub sport: u16,
    pub dport: u16,
    pub udp: bool,
}

fn words(address: [u8; 16]) -> [u32; 4] {
    let value = u128::from_be_bytes(address);
    core::array::from_fn(|i| (value >> (32 * i)) as u32)
}
impl Flow {
    fn endpoints(self, reverse: bool) -> ([u8; 16], u16, [u8; 16], u16) {
        if reverse {
            (self.remote, self.dport, self.inside, self.sport)
        } else {
            (self.inside, self.sport, self.remote, self.dport)
        }
    }
    fn hash(self, reverse: bool) -> u16 {
        let (src, sp, dst, dp) = self.endpoints(reverse);
        let mut key = [0u8; 37];
        key[0] = self.udp as u8;
        key[1..3].copy_from_slice(&sp.to_be_bytes());
        key[3..19].copy_from_slice(&src);
        key[19..21].copy_from_slice(&dp.to_be_bytes());
        key[21..].copy_from_slice(&dst);
        hash_key(key)
    }
    fn lookup(self, reverse: bool) -> Result<Option<u32>, &'static str> {
        let (src, sp, dst, dp) = self.endpoints(reverse);
        let mut key = [0u32; 11];
        key[..4].copy_from_slice(&words(dst));
        key[4..8].copy_from_slice(&words(src));
        key[8] = u32::from(sp) << 16 | u32::from(dp);
        key[10] = (1 << 4) | (u32::from(reverse) << 3) | u32::from(self.udp);
        for (i, word) in key.into_iter().enumerate() {
            write(NAT + 0x400 + 4 * i, word);
        }
        write(NAT + 0x38, 1);
        wait(NAT + 0x38, 1)?;
        Ok((read(NAT + 0x81c) & (1 << 16) != 0).then(|| (read(NAT + 0x818) >> 5) & 0xffff))
    }
    fn entry(self, router: u16, lan_port: u8, lan_mac: u16, wan_mac: u16) -> [u32; 14] {
        let mut data = [0u32; 14];
        data[..4].copy_from_slice(&words(self.remote));
        let inside = words(self.inside);
        data[4] = u32::from(self.dport);
        for (i, word) in inside.into_iter().enumerate() {
            data[4 + i] |= word << 16;
            data[5 + i] = word >> 16;
        }
        data[8] |= u32::from(self.sport) << 16;
        data[9] = u32::from(router)
            | u32::from(self.sport) << 4
            | u32::from(self.udp) << 20
            | 1 << 21
            | 1 << 22;
        data[10] = u32::from(lan_mac) << 2 | u32::from(wan_mac) << 13;
        data[11] = 4 << 15 | u32::from(lan_port) << 20 | 1 << 25;
        data
    }
}

pub(super) fn probe() -> Result<(), &'static str> {
    let flow = Flow {
        inside: 0x20010db801000000000000001234abcd_u128.to_be_bytes(),
        remote: 0x20010db80200000000000000abcd1234_u128.to_be_bytes(),
        sport: 22001,
        dport: 33001,
        udp: true,
    };
    const ROW: u16 = super::IPV6_ROW;
    table(9, 8, &words(flow.inside))?;
    table(6, ROW, &flow.entry(8, 5, 0, 0))?;
    table(2, flow.hash(false), &[u32::from(ROW)])?;
    table(0, flow.hash(true), &[u32::from(ROW)])?;
    for reverse in [false, true] {
        if flow.lookup(reverse)? != Some(2 * u32::from(ROW)) {
            return Err("IPv6 NAPT lookup");
        }
        let other = Flow {
            sport: flow.sport + 1,
            ..flow
        };
        if other.lookup(reverse)?.is_some() {
            return Err("IPv6 tuple alias");
        }
    }
    Ok(())
}

impl super::Engine {
    /// Called only on validated native TCP egress. Control packets travel
    /// in software and invalidate both lookup directions before tuple reuse.
    pub fn retire_host_v6(&mut self, f: &[u8], reverse: bool) -> Result<(), &'static str> {
        if !self.host_terminated || f.len() < 74 || f[12..14] != [0x86,0xdd]
            || f[20] != 6 || f[67] & 7 == 0 { return Ok(()); }
        let (a,b,sp,dp) = if reverse { (38,22,56,54) } else { (22,38,54,56) };
        let flow = Flow { inside: f[a..a+16].try_into().unwrap(),
            remote: f[b..b+16].try_into().unwrap(),
            sport: u16::from_be_bytes([f[sp],f[sp+1]]),
            dport: u16::from_be_bytes([f[dp],f[dp+1]]), udp:false };
        if let Some(i) = self.v6_pair.iter().position(|p| *p == Some(flow)) {
            self.remove_ipv6(i)?;
        }
        Ok(())
    }
    pub fn host_v6_return(&self, inside:[u8;16], remote:[u8;16], sport:u16, dport:u16, now:u64)->bool {
        let flow=Flow{inside,remote,sport,dport,udp:false};
        self.v6_pair.iter().enumerate().any(|(i,p)| *p==Some(flow) && self.v6_lan[i].is_none() && now<self.host_v6_until[i])
    }
    /// The return path terminates at CPU port 6.
    pub fn host_ipv6(&mut self, f:&[u8], peer:[u8;6], now:u64) -> Result<bool,&'static str> {
        self.host_ipv6_target(f,peer,now,None)
    }
    pub fn host_ipv6_target(&mut self, f:&[u8], peer:[u8;6], now:u64,
        target:Option<([u8;6],u8,u64)>) -> Result<bool,&'static str> {
        if !self.host_terminated || f.len()<74 || f[12..14]!=[0x86,0xdd] || f[14]>>4!=6
            || f[20]!=6 || f[21]<=1 || f[21]==255 || f[67]&!8!=16
            || f[66]>>4<5 || 54+usize::from(f[66]>>4)*4>f.len()
            || 54+usize::from(u16::from_be_bytes([f[18],f[19]]))!=f.len()
            || f.len()>usize::from(self.mtu)+14 {return Ok(false);}
        let flow=Flow { inside:f[22..38].try_into().unwrap(), remote:f[38..54].try_into().unwrap(),
            sport:u16::from_be_bytes([f[54],f[55]]), dport:u16::from_be_bytes([f[56],f[57]]), udp:false };
        let target = match target {
            Some((_,p,t)) if p<4 && self.lan_mask&(1<<p)!=0 && flow.dport==443
                && t>now && t-now<=1000 && self.strict_guard(6,now,t)? => target,
            _ => None,
        };
        for i in 0..super::IPV6_SLOTS {
            if self.v6_pair[i]==Some(flow) && now < self.host_v6_until[i] {
                if self.v6_lan[i].is_some() {
                    if self.v6_lan[i]==target.map(|(m,p,_)|(m,p)) {return Ok(true);}
                    self.remove_ipv6(i)?;
                } else if target.is_none() || self.strict_family==4 {
                    self.host_v6_until[i]=now+5000;
                    return Ok(true);
                } else { self.remove_ipv6(i)?; }
            }
            if self.host_v6_until[i]<=now && self.v6_pair[i].is_some() {
                self.collect_meters(now);
                self.remove_ipv6(i)?;
            }
        }
        let Some(i)=self.free_ipv6_slot() else{return Ok(false);};
        if table(0,flow.hash(true),&[])?!=0 || table(2,flow.hash(false),&[])?!=0 {return Ok(false);}
        let (mac,port,deadline) = match target {
            Some((mac,port,until)) if port<4 && self.lan_mask & (1<<port)!=0
                && flow.dport==443 && until>now && until-now<=1000
                && self.strict_family==6 => (mac,port,until),
            _ => (self.host_station,6,now+5000)
        };
        let lan=self.station(mac,port)?;
        let wan=self.station(peer,4)?;
        let row=super::IPV6_ROW-i as u16;
        let meter=super::METER_COUNT-1-i;
        let router=8+i as u16;
        table(9,router,&words(flow.inside))?;
        for (j,w) in words(flow.inside).into_iter().enumerate() {write(0x30+i*16+4*j,w);}
        let shift=16*(i%2);
        super::update(0xb0+4*(i/2),0x1ff<<shift,1<<(8+shift));
        let mut data=flow.entry(router,port,lan,wan);
        data[9] |= 7<<22;
        data[10] |= 1<<28 | ((meter as u32 & 7)<<29);
        data[11] |= meter as u32 >> 3;
        super::Meter::default().collect(meter);
        self.v6_pair[i]=Some(flow);
        self.v6_lan[i]=(port!=6).then_some((mac,port));
        self.v6_meter[i]=super::Meter::default();
        table(6,row,&data)?;
        table(2,flow.hash(false),&[u32::from(row)])?;
        table(0,flow.hash(true),&[u32::from(row)])?;
        if flow.lookup(true)?!=Some(2*u32::from(row)) || flow.lookup(false)?!=Some(2*u32::from(row)){return Err("IPv6 host lookup");}
        self.host_v6_until[i]=deadline;
        self.installed+=1;
        Ok(true)
    }
    pub fn free_ipv6_slot(&self) -> Option<usize> {
        if !self.v6_ready {
            return None;
        }
        (0..super::IPV6_SLOTS).find(|&i| {
            self.v6_pair[i].is_none()
                && !self
                    .entries
                    .get(super::METER_COUNT - 1 - i)
                    .and_then(Option::as_ref)
                    .is_some_and(|b| b.metered)
        })
    }
    pub fn install_ipv6(
        &mut self,
        index: usize,
        inside: [u8; 16],
        remote: [u8; 16],
        ports: [u16; 2],
        udp: bool,
        neighbors: [[u8; 6]; 2],
        port: u8,
    ) -> Result<bool, &'static str> {
        if self.host_terminated { return Err("host PPP only"); }
        if self.free_ipv6_slot() != Some(index) {
            return Ok(false);
        }
        let flow = Flow {
            inside,
            remote,
            sport: ports[0],
            dport: ports[1],
            udp,
        };
        if table(2, flow.hash(false), &[])? != 0 || table(0, flow.hash(true), &[])? != 0 {
            return Ok(false);
        }
        if port > 5 || self.lan_mask & (1 << port) == 0 {
            return Ok(false);
        }
        let rule_pair = if self.lan_mask.count_ones() > 1 {
            let Some(i) = self.free_rule_pair()? else {
                return Ok(false);
            };
            self.ipv6_rules[index] = Some(i);
            1 + 2 * i
        } else {
            6 + 2 * index
        };
        let lan = self.station(neighbors[0], port)?;
        let wan = self.station(neighbors[1], 4)?;
        Self::ports(self.lan_mask, false)?;
        let router = 8 + index as u16;
        let row = super::IPV6_ROW - index as u16;
        let meter = super::METER_COUNT - 1 - index;
        table(9, router, &words(inside))?;
        for (i, word) in words(inside).into_iter().enumerate() {
            write(0x30 + index * 16 + 4 * i, word);
        }
        let shift = 16 * (index % 2);
        super::update(0xb0 + 4 * (index / 2), 0x1ff << shift, 1 << (8 + shift)); // exact inside /128
        let mut data = flow.entry(router, port, lan, wan);
        let intf = u32::from(self.lan_intfs[usize::from(port)]);
        data[9] |= intf << 28;
        data[10] |= intf >> 4;
        // Paired IPv6 rows acquire free counters from the high end.
        data[10] |= 1 << 28 | ((meter as u32 & 7) << 29);
        data[11] |= meter as u32 >> 3;
        super::Meter::default().collect(meter);
        table(6, row, &data)?;
        table(2, flow.hash(false), &[u32::from(row)])?;
        table(0, flow.hash(true), &[u32::from(row)])?;
        for reverse in [false, true] {
            if flow.lookup(reverse)? != Some(2 * u32::from(row)) {
                return Err("IPv6 routed tuple lookup");
            }
            let i = usize::from(reverse);
            let (src, sp, dst, dp) = flow.endpoints(reverse);
            let ingress = [port, 4][i];
            let mut rule = if self.tags == [0; 6] {
                let mut rule =
                    crate::acl::V6Guard::ethernet(ingress, neighbors[i], self.router_macs[i]);
                rule.route(src, dst, if udp { 17 } else { 6 }, 64, (0, 10));
                if !udp {
                    rule.tcp_data();
                }
                rule
            } else {
                let mut rule =
                    crate::acl::V6Guard::ingress(ingress, self.router_macs[i], Some(neighbors[i]));
                rule.addresses(src, dst);
                rule.match_bits(436, 12, self.tags[usize::from(ingress)].into());
                // Both sides use a single 802.1Q header. The programmed slices
                // select outer/inner EtherType, IPv6 payload length and next/hop.
                rule.slice(0, 0x8100, 0xffff);
                rule.slice(1, 0x86dd, 0xffff);
                rule.slice(7, 0, 0xfc00);
                rule.slice(4, if udp { 0x1140 } else { 0x0640 }, 0xffff);
                if !udp {
                    rule.slice(5, 0x5010, 0xfff7);
                }
                rule
            };
            rule.ports(sp, dp);
            rule.install(rule_pair + i)?;
        }
        self.v6_meter[index] = super::Meter::default();
        self.v6_pair[index] = Some(flow);
        Self::ports(self.lan_mask, true)?;
        Ok(true)
    }
    pub fn withdraw_ipv6(&mut self, index: usize) -> Result<(), &'static str> {
        if self.host_terminated { return Err("host PPP only"); }
        Self::ports(self.lan_mask, false)?;
        self.remove_ipv6(index)?;
        if self.entries.iter().any(Option::is_some) || self.v6_pair.iter().any(Option::is_some) {
            Self::ports(self.lan_mask, true)?;
        }
        Ok(())
    }
    pub(super) fn remove_ipv6(&mut self, index: usize) -> Result<(), &'static str> {
        let Some(flow) = self.v6_pair[index].take() else {
            return Ok(());
        };
        // The regular sampler runs every 100 ms. Short-lived rows can
        // otherwise disappear before the watchdog observes even one hit.
        let before = self.v6_meter[index].packets;
        self.v6_meter[index].collect(super::METER_COUNT - 1 - index);
        for j in 0..2 {
            let delta = self.v6_meter[index].packets[j] - before[j];
            self.v6_hits += delta;
            if self.v6_lan[index].is_some() {self.direct_packets[1][j] += delta;}
        }
        self.v6_lan[index]=None;
        let first = self.ipv6_rules[index]
            .take()
            .map_or(6 + 2 * index, |i| 1 + 2 * i);
        for row in [first, first + 1].into_iter().filter(|_| !self.host_terminated) {
            crate::acl::mode(35, row, 0)?;
        }
        table(6, super::IPV6_ROW - index as u16, &[0; 14])?;
        table(2, flow.hash(false), &[0])?;
        table(0, flow.hash(true), &[0])?;
        super::update(0xb0 + 4 * (index / 2), 0x1ff << (16 * (index % 2)), 0);
        Ok(())
    }
}
