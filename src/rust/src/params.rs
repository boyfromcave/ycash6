use memuse::DynamicUsage;
use zcash_protocol::{
    consensus::{self, BlockHeight},
    local_consensus::{self, LocalNetwork},
};

/// Chain parameters for the networks supported by `zcashd`.
#[derive(Clone, Copy)]
pub(crate) enum Network {
    Consensus(consensus::Network),
    /// A testnet profile: the C++ chain parameters' upgrade heights, testnet address encodings.
    Test(local_consensus::LocalNetwork),
    RegTest(local_consensus::LocalNetwork),
}

impl DynamicUsage for Network {
    fn dynamic_usage(&self) -> usize {
        match self {
            Network::Consensus(params) => params.dynamic_usage(),
            // We know that `Option<BlockHeight>` allocates no memory.
            Network::Test { .. } | Network::RegTest { .. } => 0,
        }
    }

    fn dynamic_usage_bounds(&self) -> (usize, Option<usize>) {
        match self {
            Network::Consensus(params) => params.dynamic_usage_bounds(),
            // We know that `Option<BlockHeight>` allocates no memory.
            Network::Test { .. } | Network::RegTest { .. } => (0, Some(0)),
        }
    }
}

/// Constructs a `Network` from the given network string.
///
/// The heights are used for testnet and regtest, and are ignored for mainnet.
#[allow(clippy::too_many_arguments)]
pub(crate) fn network(
    network: &str,
    overwinter: i32,
    sapling: i32,
    ycash: i32,
    blossom: i32,
    heartwood: i32,
    canopy: i32,
    nu5: i32,
    nu6: i32,
    nu6_1: i32,
    nu6_2: i32,
    pqready: i32,
    vault: i32,
    yugen: i32,
) -> Result<Box<Network>, &'static str> {
    let i32_to_optional_height = |n: i32| {
        if n.is_negative() {
            None
        } else {
            Some(BlockHeight::from_u32(n.unsigned_abs()))
        }
    };

    let heights = LocalNetwork {
        overwinter: i32_to_optional_height(overwinter),
        sapling: i32_to_optional_height(sapling),
        ycash: i32_to_optional_height(ycash),
        blossom: i32_to_optional_height(blossom),
        heartwood: i32_to_optional_height(heartwood),
        canopy: i32_to_optional_height(canopy),
        nu5: i32_to_optional_height(nu5),
        nu6: i32_to_optional_height(nu6),
        nu6_1: i32_to_optional_height(nu6_1),
        nu6_2: i32_to_optional_height(nu6_2),
        pqready: i32_to_optional_height(pqready),
        vault: i32_to_optional_height(vault),
        yugen: i32_to_optional_height(yugen),
    };
    let params = match network {
        "main" => Network::Consensus(consensus::Network::MainNetwork),
        // The testnet profiles have their own upgrade heights (fast: the re-forked testnet;
        // slow and legacy: mainnet's, as shadow forks), not the old Ycash testnet's that
        // `consensus::Network::TestNetwork` hardcodes; the ZIP 212 coinbase check and the
        // builders read them here.
        "test" => Network::Test(heights),
        "regtest" => Network::RegTest(heights),
        _ => return Err("Unsupported network kind"),
    };

    Ok(Box::new(params))
}

impl consensus::Parameters for Network {
    fn network_type(&self) -> consensus::NetworkType {
        match self {
            Self::Consensus(params) => params.network_type(),
            Self::Test(_) => consensus::NetworkType::Test,
            Self::RegTest(params) => params.network_type(),
        }
    }

    fn activation_height(&self, nu: consensus::NetworkUpgrade) -> Option<consensus::BlockHeight> {
        match self {
            Self::Consensus(params) => params.activation_height(nu),
            Self::Test(params) | Self::RegTest(params) => params.activation_height(nu),
        }
    }
}

#[cfg(test)]
mod tests {
    use zcash_protocol::consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters};

    use super::network;

    #[test]
    fn testnet_uses_the_node_heights() {
        // testnet-yb-fast's heights, not the old Ycash testnet's that TestNetwork hardcodes
        // (Canopy 661,634, no Vault).
        let net = network(
            "test", 207_500, 280_000, 510_248, 510_250, 510_252, 510_254, -1, -1, -1, -1, 510_400,
            510_400, -1,
        )
        .unwrap();
        assert_eq!(net.network_type(), NetworkType::Test);
        assert_eq!(
            net.activation_height(NetworkUpgrade::Canopy),
            Some(BlockHeight::from_u32(510_254))
        );
        assert_eq!(
            net.activation_height(NetworkUpgrade::Vault),
            Some(BlockHeight::from_u32(510_400))
        );
        assert_eq!(
            net.activation_height(NetworkUpgrade::PqReady),
            Some(BlockHeight::from_u32(510_400))
        );
        assert_eq!(net.activation_height(NetworkUpgrade::Nu5), None);
    }
}
