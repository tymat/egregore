# Egregore - A modern IRC bot network inspired by Eggdrop / Wraith

## Pre-requisite knowledge

1. Read and understand the source code in artifacts/eggdrop and artifacts/wraith
2. Document the key functionality differences between the two codebases in docs/eggdrop_wraith_comparison.md


## Goals

1. Develop a new modern IRC bot network that takes inspiration from both projects and takes the best of both worlds.
2. Implement it in Rust to take advantage of all the modern programming paradigms and memory safety.

## Changes from Wraith

1. Wraith uses telnet as the main management endpoint.  This is outdated and insecure.  We will implement a web 2.0 inspired management architecture. JSON and WebSockets based system + REST style endpoints for 3rd party integration.
2. Do away with wraith's binary embedded password system.  This bot network will run on non-shared hosts (wraith designed it to run on shared hosting environments)
3. Use a message queue based bot communication system (i.e. NATS Jetstream)
4. SQLite based configuration system
5. We don't need to be compatible with all the eggdrop/wraith flags.  We can create our own configuration system.  All configuration will be done through a secure web endpoint and not through /msg or DCC.  We don't need this in the modern world.

## Required Features from Eggdrop/Wraith

1. Channel protection and all the channel protection systems.
2. EFNet Network support
3. Bot communications and configuration sharing.
4. Netsplit protections.  
5. Channel takeover and Bitch mode functionality
6. User types and and levels
7. Auto-op, Auto-voice, Banlist management
8. Flood protection

## Novel Features

1. Scripting support (future feature)
2. Module support (future feature)
3. Support for connecting to ZNC bouncer. 
