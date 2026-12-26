//! Binary radix CIDR trie for fast IPv4 and IPv6 prefix membership checks.

use std::net::IpAddr;

use ipnet::IpNet;

const TERMINAL_BIT: u32 = 0x8000_0000;
const INDEX_MASK: u32 = 0x7FFF_FFFF;
const NO_CHILD: u32 = 0x7FFF_FFFF;

#[derive(Debug, Clone, Copy)]
struct TrieNode([u32; 2]);

impl Default for TrieNode {
    fn default() -> Self {
        Self([NO_CHILD, NO_CHILD])
    }
}

impl TrieNode {
    #[inline]
    fn is_terminal(self) -> bool {
        (self.0[0] & TERMINAL_BIT) != 0
    }

    #[inline]
    fn set_terminal(&mut self) {
        self.0[0] |= TERMINAL_BIT;
    }

    #[inline]
    fn child(self, bit: usize) -> u32 {
        self.0[bit] & INDEX_MASK
    }

    #[inline]
    fn set_child(&mut self, bit: usize, child: u32) {
        self.0[bit] = (self.0[bit] & TERMINAL_BIT) | (child & INDEX_MASK);
    }
}

#[derive(Debug)]
struct BitTrie {
    nodes: Vec<TrieNode>,
    count: usize,
}

impl Default for BitTrie {
    fn default() -> Self {
        Self {
            nodes: vec![TrieNode::default()],
            count: 0,
        }
    }
}

impl BitTrie {
    fn insert(&mut self, value: u128, prefix_len: u8, total_bits: u8) {
        let mut idx = 0usize;
        let p_len = prefix_len.min(total_bits);
        for bit_pos in 0..p_len {
            if self.nodes[idx].is_terminal() {
                return;
            }
            let shift = total_bits - 1 - bit_pos;
            let bit = ((value >> shift) & 1) as usize;
            let raw_child = self.nodes[idx].child(bit);
            let next = if raw_child != NO_CHILD {
                raw_child as usize
            } else {
                let child = self.nodes.len();
                assert!(child < NO_CHILD as usize, "CIDR trie node limit exceeded");
                self.nodes.push(TrieNode::default());
                self.nodes[idx].set_child(bit, child as u32);
                child
            };
            idx = next;
        }
        if !self.nodes[idx].is_terminal() {
            self.nodes[idx].set_terminal();
            self.count += 1;
        }
    }

    #[inline]
    fn contains_v4(&self, mut bits: u32) -> bool {
        let nodes = self.nodes.as_slice();
        let mut idx = 0usize;
        for _ in 0..32 {
            let node = nodes[idx];
            if node.is_terminal() {
                return true;
            }
            let bit = (bits >> 31) as usize;
            bits <<= 1;
            let child = node.child(bit);
            if child == NO_CHILD {
                return false;
            }
            idx = child as usize;
        }
        nodes.get(idx).is_some_and(|n| n.is_terminal())
    }

    #[inline]
    fn contains_v6(&self, addr: u128) -> bool {
        let nodes = self.nodes.as_slice();
        let mut idx = 0usize;
        let mut hi = (addr >> 64) as u64;
        for _ in 0..64 {
            let node = nodes[idx];
            if node.is_terminal() {
                return true;
            }
            let bit = (hi >> 63) as usize;
            hi <<= 1;
            let child = node.child(bit);
            if child == NO_CHILD {
                return false;
            }
            idx = child as usize;
        }
        let mut lo = addr as u64;
        for _ in 0..64 {
            let node = nodes[idx];
            if node.is_terminal() {
                return true;
            }
            let bit = (lo >> 63) as usize;
            lo <<= 1;
            let child = node.child(bit);
            if child == NO_CHILD {
                return false;
            }
            idx = child as usize;
        }
        nodes.get(idx).is_some_and(|n| n.is_terminal())
    }
}

/// Dual-stack IPv4 and IPv6 CIDR trie.
#[derive(Debug, Default)]
pub struct IpCidrTrie {
    v4: BitTrie,
    v6: BitTrie,
}

impl IpCidrTrie {
    /// Creates an empty CIDR trie.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts an IPv4 or IPv6 CIDR prefix.
    pub fn insert(&mut self, net: IpNet) {
        match net {
            IpNet::V4(v4) => {
                let addr = u128::from(u32::from(v4.network()));
                self.v4.insert(addr, v4.prefix_len(), 32);
            }
            IpNet::V6(v6) => {
                let addr = u128::from(v6.network());
                self.v6.insert(addr, v6.prefix_len(), 128);
            }
        }
    }

    /// Inserts a single IPv4 or IPv6 host address (`/32` or `/128`).
    pub fn insert_ip(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(v4) => self.v4.insert(u128::from(u32::from(v4)), 32, 32),
            IpAddr::V6(v6) => self.v6.insert(u128::from(v6), 128, 128),
        }
    }

    /// Returns `true` if `ip` matches any stored prefix.
    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4.contains_v4(u32::from(v4)),
            IpAddr::V6(v6) => self.v6.contains_v6(u128::from(v6)),
        }
    }

    /// Returns the number of distinct CIDR prefixes stored.
    pub fn len(&self) -> usize {
        self.v4.count + self.v6.count
    }

    /// Returns `true` if no prefixes are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
