use crate::{
    config::{Connections, ListName},
    zones::{Chain, ResolvedRule},
};
use serde::Deserialize;
use std::fmt;

/// Which address of a packet to look up in a list.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum AddressField {
    Source,
    Destination,
}

impl AddressField {
    pub fn name(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Destination => "destination",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedRule {
    pub chain: Chain,
    pub list: ListName,
    pub ingress: Option<String>,
    pub egress: Option<String>,
    pub address: AddressField,
    pub connections: Connections,
}

/// One line of the `--check` listing.
impl fmt::Display for RenderedRule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let chain = match self.chain {
            Chain::Input => "input",
            Chain::Forward => "forward",
            Chain::Output => "output",
        };
        write!(
            formatter,
            "chain={chain} list={} match={}",
            self.list,
            self.address.name()
        )?;
        if let Some(ingress) = &self.ingress {
            write!(formatter, " ingress={ingress}")?;
        }
        if let Some(egress) = &self.egress {
            write!(formatter, " egress={egress}")?;
        }
        if self.connections == Connections::New {
            formatter.write_str(" connections=new")?;
        }
        Ok(())
    }
}

/// Expand zone alternatives to concrete rules. nftables expressions inside one rule are ANDed,
/// while separate rules provide the intended OR semantics for interfaces in a zone.
pub fn render(rules: &[ResolvedRule]) -> Vec<RenderedRule> {
    let mut out = Vec::new();
    for rule in rules {
        let ingress: Vec<Option<&String>> = if rule.ingress.is_empty() {
            vec![None]
        } else {
            rule.ingress.iter().map(Some).collect()
        };
        let egress: Vec<Option<&String>> = if rule.egress.is_empty() {
            vec![None]
        } else {
            rule.egress.iter().map(Some).collect()
        };
        for iif in &ingress {
            for oif in &egress {
                out.push(RenderedRule {
                    chain: rule.chain,
                    list: rule.list.clone(),
                    ingress: iif.map(|v| (*v).clone()),
                    egress: oif.map(|v| (*v).clone()),
                    address: rule.address,
                    connections: rule.connections,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_mapping_is_a_cross_product() {
        let mappings = vec![ResolvedRule {
            chain: Chain::Forward,
            list: "hostile".parse().unwrap(),
            address: AddressField::Source,
            ingress: vec!["wan0".into(), "wan1".into()],
            egress: vec!["lan0".into(), "lan1".into()],
            connections: Connections::New,
        }];
        let rendered = render(&mappings);
        assert_eq!(rendered.len(), 4);
        assert!(rendered.iter().all(|r| r.address == AddressField::Source));
        assert!(rendered.iter().all(|r| r.connections == Connections::New));
        assert_eq!(
            rendered[0].to_string(),
            "chain=forward list=hostile match=source ingress=wan0 egress=lan0 connections=new"
        );
    }
}
