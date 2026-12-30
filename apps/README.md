# Programs written in Phase

Each one is a single file. The bigger ones have their own test inside, and all of them built and passed it on Linux on December 30, 2026.

Run any of them like this:

```sh
phasec build --opt-level 2 apps/phase_chess/phase_chess.ph -o chess
./chess selftest
```

Run one without `selftest` to see what else it can do. Some also want a file. A few spell it `--selftest`.

They are experiments that show what Phase can express. The security and network ones follow the published standards, but nobody outside has checked them, so **don't use them to protect anything real**.

## Start with these

| Folder | What's in it |
| --- | --- |
| [first_30](first_30) | Thirty everyday programs: word count, budget, quiz, to-do list |
| [everyday_100](everyday_100) | Seventy more, most under 20 lines |

## Command line tools you already know

They take the options you use every day. [tests/tools](../tests/tools) runs each one next to the tool your system ships, and the answers have to match.

**Text**: [awk](phase_awk), [cat](phase_cat), [col](phase_col), [colrm](phase_colrm), [comm](phase_comm), [cut](phase_cut), [expand](phase_expand), [fold](phase_fold), [head](phase_head), [join](phase_join), [jq](phase_jq), [look](phase_look), [nl](phase_nl), [paste](phase_paste), [pr](phase_pr), [rev](phase_rev), [sed](phase_sed), [sort](phase_sort), [tail](phase_tail), [tr](phase_tr), [tsort](phase_tsort), [unexpand](phase_unexpand), [uniq](phase_uniq), [wc](phase_wc)

**Files**: [basename](phase_basename), [cksum](phase_cksum), [cmp](phase_cmp), [csplit](phase_csplit), [diff](phase_diff), [dirname](phase_dirname), [find](phase_find), [patch](phase_patch), [sha256](phase_sha256), [split](phase_split), [tee](phase_tee)

**Packing and looking inside**: [base64](phase_base64), [gzip](phase_gzip), [lz4](phase_lz4), [od](phase_od), [strings](phase_strings), [tar](phase_tar), [xxd](phase_xxd), [zip](phase_zip), [zstd](phase_zstd)

**Making things**: [printf](phase_printf), [QR codes](phase_qr), [seq](phase_seq), [yes](phase_yes)

They follow the Mac's versions where Linux differs, and they don't have every rare option.

## The bigger ones

**Files, text and data**: [regex](phase_regex) and [a second regex engine](phase_re2), [XML](phase_xml), [HTML](phase_html), [URLs](phase_url), [calendars](phase_ical), [mail](phase_mime), [config files](phase_hcl), [CBOR](phase_cbor), [JSON queries](phase_jmes), [JSON Schema](phase_jsonschema), [CEL rules](phase_cel), [Protocol Buffers](phase_proto), [Arrow files](phase_arrow), [three-way merge](phase_merge3), [secret scanner](phase_secretscan), [JavaScript formatter](phase_tsfmt)

**Databases and search**: [SQL](phase_sql), [column queries](phase_duck_vec), [spreadsheet cubes](phase_olap), [time series](phase_tsdb), [log-structured store](phase_rocks_lsm), [copy-on-write tree](phase_btree_cow), [bitmaps](phase_roaring), [text search](phase_fts), [word lookup](phase_fst), [nearest match](phase_hnsw_ivf), [Datalog](phase_datalog), [GraphQL](phase_graphql) and [a faster take on it](phase_graphql_jit), [ledger](phase_ledger), [counting sketches](phase_sketch)

**Shrinking things**: [Brotli](phase_brotli), [LZ4](phase_lz4_hc), [lossless shrinker](phase_shrink), [FLAC](phase_flac), [Opus](phase_opus), [WebP](phase_webp), [JPEG XL](phase_jpeg_xl), [wavelet pictures](phase_wavelet), [AV1](phase_av1), [HEVC](phase_hevc), [a small video format](phase_vid)

**Pictures, sound and shapes**: [CAD](phase_cad), [meshes](phase_mesh), [mesh simplifier](phase_qem_mesh), [ray lookup](phase_bvh), [black hole](phase_blackhole_wasm), [fonts](phase_ttf), [text shaping](phase_shape), [graph drawing](phase_dot), [page layout](phase_layout), [PDF writer](phase_pdf_gen), [sound mixer](phase_daw), [MIDI](phase_midi), [time stretch](phase_vocoder), [FFT](phase_fft)

**Physics, maths and science**: [cloth](phase_cloth), [2D physics](phase_phys2d), [3D rigid bodies](phase_rigid3d), [molecules](phase_chem_md), [robot mapping](phase_slam), [route finding](phase_nav), [hexagon maps](phase_h3), [algebra](phase_math), [sparse matrices](phase_sparse), [planning with limits](phase_simplex), [SAT](phase_sat) and [a second SAT solver](phase_cdcl_sat), [SMT](phase_smt), [error-correcting codes](phase_ec), [LDPC codes](phase_ldpc), [chess](phase_chess)

**Networks**: [DNS](phase_dns), [DNS over HTTPS](phase_doh), [HTTP router](phase_http_router), [HTTP/2](phase_h2), [HTTP/3](phase_quic_h3), [QUIC](phase_quic), [QPACK](phase_qpack), [gRPC](phase_grpc), [WebSocket](phase_ws), [WebRTC](phase_webrtc_ice), [SCTP](phase_sctp), [MQTT](phase_mqtt), [Redis protocol](phase_resp), [Postgres protocol](phase_pgwire), [BGP](phase_bgp), [BGP with OSPF](phase_bgp_ospf), [packet reader](phase_pcap), [Kademlia](phase_kademlia), [Raft store](phase_raft_kv), [Raft simulator](phase_raft_sim), [retries](phase_retry), [shared editing](phase_crdt) and [rich text](phase_rga_crdt)

**Cryptography, for study only**: [BLAKE3](phase_blake3), [NaCl boxes](phase_nacl), [secp256k1](phase_ecdsa_secp), [ML-KEM](phase_kyber_mlkem), [ML-DSA](phase_dilithium_mldsa), [X.509](phase_x509), [certificate chains](phase_pki), [JWT](phase_jwt), [passkeys](phase_passkey), [SSH messages](phase_ssh), [WireGuard messages](phase_wg), [group messaging](phase_mls), [PLONK proofs](phase_zk_plonk)

**Tools for programmers**: [code map](phase_ast), [editor server](phase_lsp), [Git objects](phase_git_engine), [build runner](phase_ninja), [version picker](phase_pubgrub), [container images](phase_oci), [linker](phase_elflink), [debug info](phase_dwarf), [optimizer](phase_ssa), [MLIR text](phase_mlir_ir), [SPIR-V](phase_spirv), [RISC-V machine](phase_riscv), [eBPF machine](phase_ebpf), [WebAssembly machine](phase_vm_jit), [garbage collector model](phase_wasm_gc)

**AI parts**: [word splitter](phase_bpe), [digit reader](phase_ocr_cnn), [vector kernels](phase_ultra_metal)
