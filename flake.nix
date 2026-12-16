{
  description = "Shikumi (仕組み) — config discovery, hot-reload, and ArcSwap store";

  # substrate.rust.library dispatches over Cargo.gen.lock (the slim gen delta,
  # reconstructed to the full BuildSpec in pure Nix) — no crate2nix, no Cargo.nix.
  inputs.substrate.url = "github:pleme-io/substrate";
  inputs.nixpkgs.follows = "substrate/nixpkgs";
  inputs.forge-gen.url = "github:pleme-io/forge-gen";
  inputs.forge-gen.inputs.substrate.follows = "substrate";

  outputs = { substrate, nixpkgs, forge-gen, ... }:
    let
      base = substrate.rust.library {
        src = ./.;
        tests.cargo.runs = [
          { args = [ "--lib" "--" "live::" ]; }
          { args = [ "--features" "model-presence" "--test" "model_presence_vectors" "--test" "model_presence_canary" ]; }
          { args = [ "--test" "model_presence_off" ]; }
        ];
      };
      lib = nixpkgs.lib;
      renderCheck = system: {
        forge-gen-render = nixpkgs.legacyPackages.${system}.runCommand "shikumi-forge-gen-render-check" { } ''
          cd ${./.}
          ${forge-gen.packages.${system}.default}/bin/forge-gen render --manifest forge-gen.toml --check
          touch $out
        '';
      };
    in
    base // {
      checks = lib.mapAttrs
        (system: checks: checks // lib.optionalAttrs (forge-gen.packages ? ${system}) (renderCheck system))
        base.checks;
    };
}
