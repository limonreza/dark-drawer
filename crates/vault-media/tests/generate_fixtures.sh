#!/bin/sh
# Regenerates the small synthetic media fixtures used by vault-media tests.
# Requires ffmpeg, ffprobe and exiftool only at fixture-generation time.
# All inputs are synthetic test patterns/tones; no personal media is used.
# The generated files are dedicated to the public domain (CC0 1.0).
set -eu
cd "$(dirname "$0")/fixtures"
F="ffmpeg -hide_banner -loglevel error -y"
E="exiftool -overwrite_original -q -q"

$F -f lavfi -i testsrc=size=64x48:rate=1 -frames:v 1 -q:v 4 cover.jpg
$E -Artist=SECRET_ARTIST -Comment=SECRET_COMMENT -XMP:Creator=SECRET_XMP -GPSLatitude=51.5 -GPSLatitudeRef=N -GPSLongitude=0.12 -GPSLongitudeRef=W cover.jpg
cp cover.jpg oriented.jpg
$E -Orientation#=6 oriented.jpg

$F -f lavfi -i testsrc=size=64x48:rate=1 -frames:v 1 cover.png
$E -Artist=SECRET_ARTIST -Comment=SECRET_COMMENT -XMP:Creator=SECRET_XMP -GPSLatitude=51.5 -GPSLatitudeRef=N -GPSLongitude=0.12 -GPSLongitudeRef=W cover.png
cp cover.png oriented.png
$E -Orientation#=6 oriented.png

python3 -c "from PIL import Image; Image.new('RGB', (64, 48), (90, 140, 200)).save('cover.webp', 'WEBP', quality=60)"
$E -Artist=SECRET_ARTIST -Comment=SECRET_COMMENT -XMP:Creator=SECRET_XMP -GPSLatitude=51.5 -GPSLatitudeRef=N -GPSLongitude=0.12 -GPSLongitudeRef=W cover.webp
cp cover.webp oriented.webp
$E -Orientation#=6 oriented.webp

python3 - <<'PY'
from PIL import Image
frames = [Image.new('RGB', (32, 24), c) for c in [(200, 40, 40), (40, 200, 40), (40, 40, 200)]]
frames[0].save('animated.png', save_all=True, append_images=frames[1:], duration=100, loop=0)
frames[0].save('animated.webp', save_all=True, append_images=frames[1:], duration=100, loop=0)
PY
$E -Artist=SECRET_ARTIST -Comment=SECRET_COMMENT -XMP:Creator=SECRET_XMP -GPSLatitude=51.5 -GPSLatitudeRef=N -GPSLongitude=0.12 -GPSLongitudeRef=W animated.png animated.webp

$F -f lavfi -i testsrc=size=64x48:rate=10:duration=1 -f lavfi -i sine=frequency=440:duration=1 -c:v libx264 -pix_fmt yuv420p -c:a aac -shortest -metadata title=SECRET_TITLE -metadata artist=SECRET_ARTIST -metadata comment=SECRET_COMMENT -metadata creation_time=2020-01-02T03:04:05Z -movflags +faststart video.mp4
$E -GPSLatitude=51.5 -GPSLatitudeRef=N -GPSLongitude=0.12 -GPSLongitudeRef=W video.mp4

$F -f lavfi -i testsrc=size=64x48:rate=10:duration=1 -f lavfi -i sine=frequency=440:duration=1 -c:v libx264 -pix_fmt yuv420p -c:a aac -shortest -metadata title=SECRET_TITLE -metadata artist=SECRET_ARTIST -metadata comment=SECRET_COMMENT -metadata creation_time=2020-01-02T03:04:05Z -movflags +faststart -f mov video.mov
$E -GPSLatitude=51.5 -GPSLatitudeRef=N -GPSLongitude=0.12 -GPSLongitudeRef=W video.mov

python3 - <<'PY'
from pathlib import Path
data = Path('video.mp4').read_bytes()
assert data[4:8] == b'ftyp' and data[8:12] == b'isom'
# Change the major brand to M4V while keeping compatible brands valid.
Path('video.m4v').write_bytes(data[:8] + b'M4V ' + data[12:])
PY

$F -f lavfi -i sine=frequency=440:duration=1 -i cover.jpg -map 0:a -map 1:v -c:a aac -b:a 64k -c:v copy -disposition:v attached_pic -metadata title=SECRET_TITLE -metadata artist=SECRET_ARTIST -metadata album=SECRET_ALBUM -metadata comment=SECRET_COMMENT -movflags +faststart audio.m4a

$F -f lavfi -i sine=frequency=440:duration=1 -i cover.jpg -map 0:a -map 1:v -c:a libmp3lame -b:a 64k -c:v copy -disposition:v attached_pic -metadata title=SECRET_TITLE -metadata artist=SECRET_ARTIST -metadata album=SECRET_ALBUM -metadata comment=SECRET_COMMENT -id3v2_version 4 -write_id3v1 1 audio.mp3

$F -f lavfi -i sine=frequency=440:duration=1 -c:a flac -metadata title=SECRET_TITLE -metadata artist=SECRET_ARTIST -metadata album=SECRET_ALBUM -metadata comment=SECRET_COMMENT audio.flac

python3 - <<'PY'
import struct
from pathlib import Path

def ftyp(major, compat=()):
    body = major + b'\0\0\0\0' + b''.join(compat)
    return struct.pack('>I', 8 + len(body)) + b'ftyp' + body

Path('image.heic').write_bytes(ftyp(b'heic', [b'mif1', b'heic']))
Path('image.heif').write_bytes(ftyp(b'mif1', [b'mif1']))
Path('image.avif').write_bytes(ftyp(b'avif', [b'mif1', b'avif']))
PY
