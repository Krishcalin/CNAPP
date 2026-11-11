#!/bin/sh
# Regenerate the Amazon Linux 2 Berkeley DB rpmdb fixtures in tests/fixtures/rpmdb_bdb/.
#
# These are the ground truth for engine/aws_sidescan_bdb.py: a REAL rpmdb written by
# rpm 4.11.3 and libdb 5.3 (what Amazon Linux 2, RHEL 7 and CentOS 7 ship), the same records
# re-written by libdb's own db_load in the other byte order and at other page sizes and fill
# factors, and what `rpm -qa` and `db_dump` themselves report for them.
# tests/test_rpmdb_bdb.py holds the parser to those reports.
#
# Two stages, each in a throwaway container, run from the repository root:
#
#   # 1. the databases, in Amazon Linux 2 itself (ECR Public's copy, or Docker Hub's)
#   docker run --rm -v "$PWD:/work" -w /work public.ecr.aws/amazonlinux/amazonlinux:2 \
#       sh scripts/gen_rpmdb_bdb_fixtures.sh rpmdb tests/fixtures/rpmdb_bdb
#
#   # 2. a small Amazon Linux 2-shaped ext4 volume holding that rpmdb, for the end-to-end
#   #    side-scan test (any Debian image with e2fsprogs and xz-utils; the P2.1 generator
#   #    image from scripts/gen_sidescan_fs_fixtures.sh works)
#   docker run --rm -v "$PWD:/work" -w /work overwatch-fsgen \
#       sh scripts/gen_rpmdb_bdb_fixtures.sh image tests/fixtures/rpmdb_bdb
#
# Stage 1 needs the network once, to `yum install libdb-utils xz` inside the container. The
# rpmdb is copied BEFORE that install, so the fixture is the image's own database, cut down
# to a handful of packages with `rpm -e --justdb` and compacted with `rpm --rebuilddb`.
#
# What each fixture exercises:
#   al2-min-le4096   the database exactly as rpm wrote it: every header is larger than a
#                    quarter page, so every value is an overflow chain (bash's is ~14 pages)
#   al2-min-be4096   the same records, big-endian (what a ppc64/s390x host writes)
#   al2-min-be512ff1 big-endian, 512-byte pages (chains of ~100 pages) and a fill factor of
#                    one key per bucket, so the bucket-to-page map crosses several doublings
#   al2-min-le65536  64 KiB pages: the small headers are stored ON the bucket page
#   name-le512ff100  rpm's Name index (107 keys) re-loaded as a hash: long bucket chains
#   name-be512ff1    the same, big-endian, ~128 buckets
# The packages kept: openssl-libs and system-release carry an epoch, basesystem is noarch,
# and gpg-pubkey is the pseudo-package every parser must skip.
#
# rpm stamps install times and libdb stamps a file id, so a regeneration is equivalent
# rather than byte-identical: the expected listings (and therefore the tests) are what must
# not change, unless the base image moved the packages, in which case they move with it.
set -eu

STAGE=${1:?usage: gen_rpmdb_bdb_fixtures.sh rpmdb|image [out-dir]}
OUT=${2:-tests/fixtures/rpmdb_bdb}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT INT TERM
mkdir -p "$OUT"

KEEP="basesystem bash gpg-pubkey openssl-libs system-release xz-libs zlib"
QF='%{NAME}\t%|EPOCH?{%{EPOCH}}:{-}|\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'

records() {   # records <db-file>: every key/value pair (hex), one per line, sorted
    db_dump "$1" | sed '1,/^HEADER=END$/d;/^DATA=END$/d' | paste - - | LC_ALL=C sort
}

if [ "$STAGE" = rpmdb ]; then
    grep -q '^ID="amzn"' /etc/os-release && grep -q '^VERSION_ID="2"' /etc/os-release
    rm -f "$OUT"/*.xz "$OUT"/*.tsv "$OUT"/*.records.txt "$OUT"/GENERATED.txt
    cp -a /var/lib/rpm "$W/db"
    rm -f "$W/db"/__db.* "$W/db"/.dbenv.lock "$W/db"/.rpm.lock
    cp /etc/os-release "$OUT/al2.os-release"
    yum install -y -q libdb-utils xz >/dev/null

    # rpm's Name index: 107 small keys, taken before the cut
    db_dump "$W/db/Name" > "$W/name.txt"

    rpm -qa --dbpath "$W/db" --qf '%{NAME}\n' | LC_ALL=C sort -u > "$W/names.txt"
    while read -r n; do
        case " $KEEP " in
            *" $n "*) ;;
            *) rpm -e --justdb --nodeps --noscripts --notriggers --allmatches \
                   --dbpath "$W/db" "$n" ;;
        esac
    done < "$W/names.txt"
    rpm --rebuilddb --dbpath "$W/db"
    rm -f "$W/db"/__db.*
    rpm -qa --dbpath "$W/db" --qf "$QF" | LC_ALL=C sort > "$OUT/al2-min.expected.tsv"
    [ "$(wc -l < "$OUT/al2-min.expected.tsv")" -eq "$(echo $KEEP | wc -w)" ]

    cp "$W/db/Packages" "$W/al2-min-le4096"
    db_dump "$W/db/Packages" > "$W/pk.txt"
    db_load -c db_lorder=4321 -t hash -f "$W/pk.txt" "$W/al2-min-be4096"
    db_load -c db_lorder=4321 -c db_pagesize=512 -c h_ffactor=1 -t hash -f "$W/pk.txt" \
        "$W/al2-min-be512ff1"
    db_load -c db_lorder=1234 -c db_pagesize=65536 -t hash -f "$W/pk.txt" "$W/al2-min-le65536"
    db_load -c db_lorder=1234 -c db_pagesize=512 -c h_ffactor=100 -t hash -f "$W/name.txt" \
        "$W/name-le512ff100"
    db_load -c db_lorder=4321 -c db_pagesize=512 -c h_ffactor=1 -t hash -f "$W/name.txt" \
        "$W/name-be512ff1"

    records "$W/al2-min-le4096" > "$W/want-pk.txt"
    for v in al2-min-le4096 al2-min-be4096 al2-min-be512ff1 al2-min-le65536; do
        db_verify -q "$W/$v"
        records "$W/$v" | cmp -s - "$W/want-pk.txt"
        xz -9e -T1 -c "$W/$v" > "$OUT/$v.Packages.xz"
    done
    records "$W/name-le512ff100" > "$OUT/name.records.txt"
    for v in name-le512ff100 name-be512ff1; do
        db_verify -q "$W/$v"
        records "$W/$v" | cmp -s - "$OUT/name.records.txt"
        xz -9e -T1 -c "$W/$v" > "$OUT/$v.db.xz"
    done

    {
        echo "generated by scripts/gen_rpmdb_bdb_fixtures.sh (stage rpmdb)"
        grep '^PRETTY_NAME=' /etc/os-release
        rpm --version
        rpm -q libdb libdb-utils
        xz --version | head -n1
        for v in al2-min-le4096 al2-min-be4096 al2-min-be512ff1 al2-min-le65536 \
                 name-le512ff100 name-be512ff1; do
            echo
            echo "db_stat -d $v ($(stat -c %s "$W/$v") bytes)"
            db_stat -d "$W/$v" | grep -Ei 'byte order|page size|fill factor|keys in|buckets|overflow pages'
        done
    } > "$OUT/GENERATED.txt"
elif [ "$STAGE" = image ]; then
    # An Amazon Linux 2-shaped root: its real os-release, the BDB rpmdb where rpm keeps it,
    # and an fstab naming only this volume. ext4, because `mkfs.ext4 -d` needs no mount; the
    # xfs reader is held to its own golden images by test_sidescan_fs_golden.
    export E2FSPROGS_FAKE_TIME=1700000000
    rm -f "$OUT"/amzn2-ext4.img.xz
    T="$W/tree"
    mkdir -p "$T/etc" "$T/var/lib/rpm" "$T/root" "$T/tmp" "$T/home/ec2-user"
    cp "$OUT/al2.os-release" "$T/etc/os-release"
    echo "Amazon Linux release 2 (Karoo)" > "$T/etc/system-release"
    printf 'UUID=3d2c1b0a-9f8e-4d7c-8b6a-5f4e3d2c1b0a / ext4 defaults,noatime 1 1\n' > "$T/etc/fstab"
    xz -dc "$OUT/al2-min-le4096.Packages.xz" > "$T/var/lib/rpm/Packages"
    chmod 0644 "$T/var/lib/rpm/Packages" "$T/etc/os-release" "$T/etc/fstab" "$T/etc/system-release"
    find "$T" -exec touch -h -d @1700000000 {} +
    truncate -s 16M "$W/amzn2.img"
    mkfs.ext4 -q -F -b 4096 -I 256 -U 3d2c1b0a-9f8e-4d7c-8b6a-5f4e3d2c1b0a \
        -E hash_seed=4e5f6071-8293-4a4b-9c5d-6e7f8091a2b3,root_owner=0:0 -L / \
        -d "$T" "$W/amzn2.img"
    xz -9e -T1 -c "$W/amzn2.img" > "$OUT/amzn2-ext4.img.xz"
    {
        echo
        echo "generated by scripts/gen_rpmdb_bdb_fixtures.sh (stage image)"
        mke2fs -V 2>&1 | head -n1
        echo "amzn2-ext4 raw size: $(stat -c %s "$W/amzn2.img") bytes"
    } >> "$OUT/GENERATED.txt"
else
    echo "unknown stage: $STAGE" >&2
    exit 2
fi
ls -l "$OUT"
