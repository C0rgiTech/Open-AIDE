#!/usr/bin/env bash


mkdir run

cd ./run/

../mvnw compile exec:java --file ../pom.xml -Dexec.mainClass="dev.aide.Main"
