# File Integrity Monitor (C, macOS)

A simple Tripwire-style file integrity monitor that baselines a directory (SHA-256 per file)
and later detects adds/modifies/deletes.

## Build
make

## Demo
mkdir demo
echo hello > demo/a.txt
FIM_KEY='secret' ./fim init demo baseline.txt --sign
./fim check demo baseline.txt

echo changed >> demo/a.txt
./fim check demo baseline.txt

##Example output 
A new.txt
M a.txt
D old.txt

Legend: A=Added, M=Modified, D=Deleted
Exit codes: 0=no changes, 1=changes found, 2=error
