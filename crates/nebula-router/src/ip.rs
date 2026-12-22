//! Binary radix CIDR trie for fast IPv4 and IPv6 prefix membership checks.

use std::net::IpAddr;

use ipnet::IpNet;

#[derive(Debug, Default)]
struct TrieNode {
    terminal: bool,
    children: [Option<usize>; 2],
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
            if self.nodes[idx].terminal {
                return;
            }
            let shift = total_bits - 1 - bit_pos;
            let bit = ((value >> shift) & 1) as usize;
            let next = match self.nodes[idx].children[bit] {
                Some(child) => child,
                None => {
                    let child = self.nodes.len();
                    self.nodes.push(TrieNode::default());
                    self.nodes[idx].children[bit] = Some(child);
                    child
                }
            };
            idx = next;
        }
        if !self.nodes[idx].terminal {
            self.nodes[idx].terminal = true;
            self.count += 1;
        }
    }

    fn contains(&self, value: u128, total_bits: u8) -> bool {
        let mut idx = 0usize;
        for bit_pos in 0..total_bits {
            if self.nodes[idx].terminal {
                return true;
            }
            let shift = total_bits - 1 - bit_pos;
            let bit = ((value >> shift) & 1) as usize;
            match self.nodes[idx].children[bit] {
                Some(child) => idx = child,
                None => return false,
            }
        }
        self.nodes[idx].terminal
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
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4.contains(u128::from(u32::from(v4)), 32),
            IpAddr::V6(v6) => self.v6.contains(u128::from(v6), 128),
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
