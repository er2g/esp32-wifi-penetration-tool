#!/usr/bin/env python3
"""Convert HTML file to gzipped C header for ESP32 embedding."""
import gzip
import sys
import os

def html_to_header(html_file, header_file, var_name="page_index"):
    with open(html_file, 'rb') as f:
        raw = f.read()

    compressed = gzip.compress(raw, compresslevel=9)

    print(f"Original: {len(raw)} bytes")
    print(f"Compressed: {len(compressed)} bytes")
    print(f"Ratio: {len(compressed)/len(raw)*100:.1f}%")

    with open(header_file, 'w') as f:
        f.write(f"#ifndef PAGE_INDEX_H\n#define PAGE_INDEX_H\n\n")
        f.write(f"// Auto-generated from {os.path.basename(html_file)}\n")
        f.write(f"// Original: {len(raw)} bytes, Compressed: {len(compressed)} bytes\n\n")
        f.write(f"unsigned char {var_name}[] = {{\n")

        for i in range(0, len(compressed), 12):
            chunk = compressed[i:i+12]
            hex_str = ', '.join(f'0x{b:02X}' for b in chunk)
            f.write(f"  {hex_str},\n")

        f.write(f"}};\n\n")
        f.write(f"unsigned int {var_name}_len = {len(compressed)};\n\n")
        f.write(f"#endif\n")

    print(f"Written: {header_file}")

if __name__ == '__main__':
    script_dir = os.path.dirname(os.path.abspath(__file__))
    html_file = os.path.join(script_dir, 'index_unified.html')
    header_file = os.path.join(script_dir, 'page_index.h')
    html_to_header(html_file, header_file)
