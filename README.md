# Packet Inspector

A lightweight network packet parsing and inspection
library written in C.

## Project Goals

- Parse network packets from raw byte buffers.
- Support hexadecimal and binary packet inputs.
- Implement protocol parsing independently.
- Provide a reusable C library.
- Offer a command-line inspection application.

## Supported Protocols

- Ethernet II: Planned
- IPv4: Planned
- TCP: Planned
- UDP: Planned
- ICMP: Planned
- ARP: Planned

## Technology Stack

- C17
- GCC / Clang
- CMake
- CTest

## Project Status

Early development — Milestone 1.

## Build

```bash
cmake -S . -B build
cmake --build build