#!/bin/sh
# Regenerate the side-scan filesystem golden images in tests/fixtures/sidescan_fs/.
#
# These images are the ground truth for engine/aws_sidescan_{ext4,xfs,lvm,vfs}.py: real
# filesystems written by the real tools (mkfs.ext4 -d, mkfs.xfs -p, LVM2, sfdisk), from the
# source trees defined in tests/_sidescan_fs_tree.py, with a manifest of what each tree held.
# tests/test_sidescan_fs_golden.py asserts the userspace readers read them byte-identically.
#
# Run it in a throwaway Linux container. It needs --privileged ONLY for the LVM step
# (pvcreate needs a block device, so the PV partition is attached to a loop device; no
# filesystem is ever mounted and no LV is ever activated):
#
#   docker build -t overwatch-fsgen - <<'EOF'
#   FROM python:3.12-slim
#   RUN apt-get update && apt-get install -y --no-install-recommends \
#       e2fsprogs xfsprogs lvm2 fdisk rpm xz-utils sqlite3
#   EOF
#   docker run --rm --privileged -v "$PWD:/work" -w /work overwatch-fsgen \
#       sh scripts/gen_sidescan_fs_fixtures.sh tests/fixtures/sidescan_fs
#
# Committed images were produced with (Debian 13 "trixie" packages):
#   e2fsprogs 1.47.2, xfsprogs 6.13.0, lvm2 2.03.31, util-linux (sfdisk) 2.41.5,
#   rpm 4.20.1 (sqlite backend), xz-utils 5.8.
# The exact versions of a run are written to $OUT/GENERATED.txt. UUIDs, labels and the
# ext4 hash seed are fixed; e2fsprogs runs under E2FSPROGS_FAKE_TIME. LVM and rpm stamp
# their own ids and times, and mkfs.xfs stamps the current time, so a regeneration is
# equivalent rather than byte-identical: the manifests (and therefore the tests) are what
# must not change.
set -eu

OUT=${1:-tests/fixtures/sidescan_fs}
HERE=$(pwd)
W=$(mktemp -d)
LOOP=""
cleanup() {
    if [ -n "$LOOP" ]; then losetup -d "$LOOP" 2>/dev/null || true; fi
    rm -rf "$W"
}
trap cleanup EXIT INT TERM

export E2FSPROGS_FAKE_TIME=1700000000
# xfsprogs >= 5.19 refuses data devices under 300 MB except for fstests; these are the
# fstests escape-hatch variables (they change only that size check).
export TEST_DIR=1 TEST_DEV=1 QA_CHECK_FS=1
TREE="python3 $HERE/tests/_sidescan_fs_tree.py"
mkdir -p "$OUT"
rm -f "$OUT"/*.img.xz "$OUT"/*.manifest.json* "$OUT"/*.segments.txt

tree() {   # tree <variant> -> $W/tree-<variant>
    $TREE materialize "$1" "$W/tree-$1"
}
manifest() {   # manifest <variant>
    $TREE manifest "$1" "$OUT/$1.manifest.json" "$W/tree-$1"
    xz -9 -f "$OUT/$1.manifest.json"
}

# A REAL sqlite rpmdb (rpm --justdb), replacing the placeholder at <path-in-tree>.
rpmdb() {   # rpmdb <variant> <path-in-tree>
    db="$W/rpmdb-$1"; top="$W/rpmbuild-$1"
    mkdir -p "$db" "$top/SPECS"
    rpm --define '_db_backend sqlite' --initdb --dbpath "$db"
    $TREE rpms "$1" > "$W/rpms-$1.txt"
    [ -s "$W/rpms-$1.txt" ]
    while read -r name epoch ver rel; do
        spec="$top/SPECS/$name.spec"
        {
            echo "Name: $name"; echo "Version: $ver"; echo "Release: $rel"
            [ "$epoch" = "-" ] || echo "Epoch: $epoch"
            echo "Summary: MonitorCloud side-scan fixture"; echo "License: MIT"
            echo "BuildArch: x86_64"; echo "%description"; echo "fixture"; echo "%files"
        } > "$spec"
        rpmbuild --quiet --define "_topdir $top" --define '_build_id_links none' -bb "$spec" >/dev/null
        rpm --define '_db_backend sqlite' -i --justdb --nodeps --noscripts --notriggers \
            --ignorearch --ignoreos --dbpath "$db" "$top"/RPMS/x86_64/"$name"-*.rpm || exit 1
    done < "$W/rpms-$1.txt"
    [ "$(rpm --define "_db_backend sqlite" -qa --dbpath "$db" | wc -l)" -eq "$(wc -l < "$W/rpms-$1.txt")" ]
    sqlite3 "$db/rpmdb.sqlite" 'PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE;' >/dev/null
    dst="$W/tree-$1$2"
    cp "$db/rpmdb.sqlite" "$dst"
    chmod 0644 "$dst"; touch -d @1700000000 "$dst"
}

ext4() {   # ext4 <image> <size> <tree-variant> [mkfs args...]
    img=$1; size=$2; v=$3; shift 3
    truncate -s "$size" "$img"
    mkfs.ext4 -q -F "$@" -d "$W/tree-$v" "$img"
}

pack() {   # pack <image> <name>
    xz -9e -T1 -c "$1" > "$OUT/$2.img.xz"
}

# ── 1. bare ext4 (Debian): default features (64bit, extents, flex_bg, metadata_csum),
#       htree directories (e2fsck -D), a depth-2 extent tree, a 1 TiB sparse file ───────
tree debian-ext4; manifest debian-ext4
ext4 "$W/debian-ext4.img" 64M debian-ext4 -b 4096 -I 256 -g 4096 -U 5a1d2e3f-4b5c-4d6e-8f70-81920a1b2c3d \
    -E hash_seed=0b1c2d3e-4f50-4617-8829-3a4b5c6d7e8f,root_owner=0:0 -L debroot
e2fsck -fyD "$W/debian-ext4.img" >/dev/null 2>&1 || [ $? -le 1 ]
pack "$W/debian-ext4.img" debian-ext4

# ── 2. bare ext4 (Alpine): 1 KiB blocks, inline_data, meta_bg (no resize_inode) ───────
tree alpine-inline; manifest alpine-inline
ext4 "$W/alpine.img" 48M alpine-inline -b 1024 -g 1024 -N 400 -I 256 \
    -O inline_data,meta_bg,^resize_inode -U 6b2e3f40-5c6d-4e7f-8091-a2b3c4d5e6f7 -L alpine
pack "$W/alpine.img" alpine-inline

# ── 3. bare ext3 (Ubuntu 14.04-style): 1 KiB blocks, indirect block maps ──────────────
tree ubuntu-ext3; manifest ubuntu-ext3
truncate -s 32M "$W/ext3.img"
mkfs.ext3 -q -F -b 1024 -I 128 -U 7c3f4051-6d7e-4f80-91a2-b3c4d5e6f708 -d "$W/tree-ubuntu-ext3" "$W/ext3.img"
pack "$W/ext3.img" ubuntu-ext3

# ── 4. GPT disk (Amazon Linux 2023-style): xfs v5 root + ext4 /boot + BIOS boot + ESP ──
tree amzn-xfs; rpmdb amzn-xfs /usr/lib/sysimage/rpm/rpmdb.sqlite; manifest amzn-xfs
tree amzn-boot; manifest amzn-boot
$TREE protofile "$W/tree-amzn-xfs" > "$W/amzn.proto"
truncate -s 64M "$W/amzn-root.img"
mkfs.xfs -q -f -m uuid=7e3c1f6a-0b1d-4a52-9d6e-0a1b2c3d4e5f -L amzn-root \
    -p "$W/amzn.proto" "$W/amzn-root.img"
ext4 "$W/amzn-boot.img" 80M amzn-boot -U 0f0e0d0c-0b0a-4908-8706-050403020100 -L boot
truncate -s 155M "$W/amzn-gpt.img"
sfdisk -q "$W/amzn-gpt.img" <<'EOF'
label: gpt
label-id: 9C1D3D2E-4E5F-4A6B-8C7D-0E1F2A3B4C5D
unit: sectors
first-lba: 2048
start=2048, size=131072, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=1B2C3D4E-5F60-4718-8293-A4B5C6D7E8F9, name="root"
start=133120, size=163840, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid=2C3D4E5F-6071-4829-93A4-B5C6D7E8F90A, name="boot"
start=296960, size=2048, type=21686148-6449-6E6F-744E-656564454649, name="BIOS"
start=299008, size=16384, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="EFI"
EOF
dd if="$W/amzn-root.img" of="$W/amzn-gpt.img" bs=512 seek=2048 conv=notrunc,sparse status=none
dd if="$W/amzn-boot.img" of="$W/amzn-gpt.img" bs=512 seek=133120 conv=notrunc,sparse status=none
pack "$W/amzn-gpt.img" amzn-gpt

# ── 5. MBR disk (RHEL 9-style): ext4 /boot + an LVM PV holding root (two segments),
#       swap and home; root's fstab mounts /boot by UUID and /home by /dev/mapper ────────
tree rhel-root; rpmdb rhel-root /var/lib/rpm/rpmdb.sqlite; manifest rhel-root
tree rhel-home; manifest rhel-home
tree rhel-boot; manifest rhel-boot
ext4 "$W/rhel-root.img" 40M rhel-root -b 4096 -I 256 -U 8d405162-7e8f-4091-a2b3-c4d5e6f70819 -L root
ext4 "$W/rhel-home.img" 48M rhel-home -b 4096 -I 256 -U 9e516273-8f90-41a2-b3c4-d5e6f708192a -L home
ext4 "$W/rhel-boot.img" 32M rhel-boot -U 11111111-2222-4333-8444-555555555555 -L boot
truncate -s 133M "$W/rhel.img"
sfdisk -q "$W/rhel.img" <<'EOF'
label: dos
label-id: 0x0c0ffee0
unit: sectors
start=2048, size=65536, type=83
start=67584, size=204800, type=8e
EOF
dd if="$W/rhel-boot.img" of="$W/rhel.img" bs=512 seek=2048 conv=notrunc,sparse status=none
LOOP=$(losetup -f --show -o $((67584 * 512)) --sizelimit $((204800 * 512)) "$W/rhel.img")
CFG='devices { obtain_device_list_from_udev=0 use_devicesfile=0 } activation { udev_sync=0 udev_rules=0 monitoring=0 }'
pvcreate --config "$CFG" --devices "$LOOP" -ff -y "$LOOP" >/dev/null
vgcreate --config "$CFG" --devices "$LOOP" -s 1m rhel "$LOOP" >/dev/null
lvcreate --config "$CFG" --devices "$LOOP" -an -Zn -n root -l 20 rhel >/dev/null 2>&1
lvcreate --config "$CFG" --devices "$LOOP" -an -Zn -n swap -l 8 rhel >/dev/null 2>&1
lvcreate --config "$CFG" --devices "$LOOP" -an -Zn -n home -l 48 rhel >/dev/null 2>&1
lvextend --config "$CFG" --devices "$LOOP" -l +20 rhel/root >/dev/null 2>&1
PESTART=$(pvs --config "$CFG" --devices "$LOOP" --noheadings --nosuffix --units b -o pe_start "$LOOP" | tr -d ' ')
lvs --config "$CFG" --devices "$LOOP" --segments --noheadings --separator : \
    -o lv_name,seg_start_pe,seg_size_pe,seg_pe_ranges rhel > "$W/segs.txt"
losetup -d "$LOOP"; LOOP=""
# write each LV's filesystem through the PE map LVM itself reported (1 MiB extents)
P2=$((67584 * 512))
while IFS=: read -r lv start count dev range; do
    lv=$(echo "$lv" | tr -d ' ')
    [ "$lv" = root ] || [ "$lv" = home ] || continue
    first=${range%-*}
    dd if="$W/rhel-$lv.img" of="$W/rhel.img" bs=1M skip="$start" count="$count" \
        seek=$(((P2 + PESTART) / 1048576 + first)) conv=notrunc,sparse status=none
done < "$W/segs.txt"
cp "$W/segs.txt" "$OUT/rhel-lvm.segments.txt"
pack "$W/rhel.img" rhel-lvm

# ── 6. bare xfs v4 (no CRCs, ftype=1): the pre-2015 default still on old RHEL 7 roots ──
tree debian-xfs4; manifest debian-xfs4
$TREE protofile "$W/tree-debian-xfs4" > "$W/xfs4.proto"
truncate -s 64M "$W/xfs4.img"
mkfs.xfs -q -f -m crc=0,finobt=0,rmapbt=0,reflink=0,bigtime=0,inobtcount=0 \
    -i sparse=0,nrext64=0 -n ftype=1 -m uuid=a0617384-9fa1-42b3-c4d5-e6f708192a3b \
    -p "$W/xfs4.proto" "$W/xfs4.img" 2>/dev/null
pack "$W/xfs4.img" debian-xfs4

# ── provenance ─────────────────────────────────────────────────────────────────
{
    echo "generated by scripts/gen_sidescan_fs_fixtures.sh"
    mke2fs -V 2>&1 | head -n1
    mkfs.xfs -V
    lvm version 2>/dev/null | head -n1
    sfdisk --version
    rpm --version
    xz --version | head -n1
    echo
    echo "debugfs: debian-ext4 /usr/share/many flags"
    debugfs -R 'stat /usr/share/many' "$W/debian-ext4.img" 2>/dev/null | grep -m1 Flags
    echo "debugfs: debian-ext4 /var/lib/frag.bin extent depth"
    debugfs -R 'dump_extents /var/lib/frag.bin' "$W/debian-ext4.img" 2>/dev/null | sed -n 2p
    for d in /etc/sf /etc/blk /usr/share/leaf /usr/share/node; do
        echo "xfs_db: amzn-root $d format + size"
        xfs_db -r -c "path $d" -c inode -c 'p core.format core.size' "$W/amzn-root.img"
        xfs_db -r -c "path $d" -c bmap "$W/amzn-root.img"
    done
    echo "xfs_db: amzn-root /var/lib/frag.bin data fork"
    xfs_db -r -c 'path /var/lib/frag.bin' -c inode -c 'p core.format core.nextents' "$W/amzn-root.img"
    echo "lvm segments (lv:start_pe:size_pe:dev:pe_range), pe_start=$PESTART"
    cat "$W/segs.txt"
    echo
    echo "raw image sizes (bytes): "
    for f in debian-ext4 alpine ext3 amzn-gpt rhel xfs4; do
        printf '  %s %s\n' "$f" "$(stat -c %s "$W/$f.img")"
    done
} > "$OUT/GENERATED.txt"
ls -l "$OUT"
