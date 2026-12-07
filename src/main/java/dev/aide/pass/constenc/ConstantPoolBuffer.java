package dev.aide.pass.constenc;

import dev.aide.util.AideLogger;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

public class ConstantPoolBuffer {
    private volatile Object stateValue = new ConstantPoolBuffer.PoolBackingState();

    public int countMatchingItems(byte[] bytes) throws IOException {
        ConstantPoolBuffer.PoolBackingState poolBackingState = this.resolvePoolBackingState();
        synchronized (poolBackingState) {
            int intSize = poolBackingState.bytecodeBuffer.size();
            poolBackingState.stateValue.writeInt(bytes.length);
            poolBackingState.stateValue.write(bytes);
            return intSize;
        }
    }

    private ConstantPoolBuffer.PoolBackingState resolvePoolBackingState() {
        if (this.stateValue instanceof ConstantPoolBuffer.PoolBackingState) {
            return (ConstantPoolBuffer.PoolBackingState) this.stateValue;
        }

        AideLogger.warn("Native instance not available, falling back to Java implementation");
        this.stateValue = new ConstantPoolBuffer.PoolBackingState();
        return (ConstantPoolBuffer.PoolBackingState) this.stateValue;
    }

    public byte[] readSharedNativeState() {
        ConstantPoolBuffer.PoolBackingState poolBackingState = this.resolvePoolBackingState();
        synchronized (poolBackingState) {
            return poolBackingState.bytecodeBuffer.toByteArray();
        }
    }

    public List<ConstantTokenEntry> readSharedNativeStateAlt() {
        ConstantPoolBuffer.PoolBackingState poolBackingState = this.resolvePoolBackingState();
        synchronized (poolBackingState) {
            return new ArrayList<>(poolBackingState.tokenEntries);
        }
    }

    public int countLoadedClasses() {
        ConstantPoolBuffer.PoolBackingState poolBackingState = this.resolvePoolBackingState();
        synchronized (poolBackingState) {
            return poolBackingState.tokenEntries.size();
        }
    }

    public int readSharedNativeState(ConstantTokenEntry constantTokenEntry) {
        ConstantPoolBuffer.PoolBackingState poolBackingState = this.resolvePoolBackingState();
        synchronized (poolBackingState) {
            int intSize = poolBackingState.tokenEntries.size();
            poolBackingState.tokenEntries.add(constantTokenEntry);
            return intSize;
        }
    }

    public boolean countLoadedClassesAlt() {
        ConstantPoolBuffer.PoolBackingState poolBackingState = this.resolvePoolBackingState();
        synchronized (poolBackingState) {
            return poolBackingState.tokenEntries.isEmpty();
        }
    }

    public boolean readSharedNativeStateSecondary() {
        ConstantPoolBuffer.PoolBackingState poolBackingState = this.resolvePoolBackingState();
        synchronized (poolBackingState) {
            return !poolBackingState.tokenEntries.isEmpty() || poolBackingState.bytecodeBuffer.size() > 0;
        }
    }

    private static class PoolBackingState {
        final ByteArrayOutputStream bytecodeBuffer = new ByteArrayOutputStream();
        final DataOutputStream stateValue = new DataOutputStream(this.bytecodeBuffer);
        final List<ConstantTokenEntry> tokenEntries = new ArrayList<>();

        public List<ConstantTokenEntry> getTokenEntries() {
            return this.tokenEntries;
        }
    }
}
