# A20s DTBO reference image

The kernel workflow downloads the DTBO prebuilt from the public TeamWin A20s recovery device tree at commit
\`3fb638c52fd52ade6f5b5a474fb44ae505e57340\`.

Pinned Git blob SHA-1: \`4665fb3e563de46d62f3e77ebb4654301ceaf3ec\`.

The image is an Android DT table v0 with one entry, 2048-byte pages, board ID \`<8 0>\`, and model
\`Qualcomm Technologies, Inc. SDM450 + PMI632 MTP S3\`. CI verifies the hash, table bounds, FDT structure,
model, board ID, and presence of the overlay symbol node before including it as \`dtbo.img\`.

This is an upstream TeamWin recovery-tree reference, not a stock SM-A207M firmware partition.
It is included to make the known A20s MTP-S3 DTBO explicit and reproducible; it is not represented as
hardware-verified for every A20s variant.