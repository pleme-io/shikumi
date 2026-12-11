{
  description = "Shikumi (仕組み) — config discovery, hot-reload, and ArcSwap store";

  # substrate.rust.library dispatches over Cargo.gen.lock (the slim gen delta,
  # reconstructed to the full BuildSpec in pure Nix) — no crate2nix, no Cargo.nix.
  inputs.substrate.url = "github:pleme-io/substrate";

  outputs = { substrate, ... }: substrate.rust.library {
    src = ./.;
    tests.cargo.runs = [ { args = [ "--lib" "--" "live::" ]; } ];
  };
}
