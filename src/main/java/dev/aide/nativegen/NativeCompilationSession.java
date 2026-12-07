package dev.aide.nativegen;

import java.io.IOException;
import java.util.List;
import java.util.Map.Entry;
import java.util.Map;
import org.objectweb.asm.Label;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;
import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.MethodAccessFlags;
import dev.aide.util.AideLogger;
import dev.aide.vm.DataFlowGraphEmitter;
import dev.aide.vm.DataFlowVmEmitter;
import dev.aide.vm.RegisterVmEmitter;
import dev.aide.vm.StackVmEmitter;
import dev.aide.vm.VFlagsVmEmitter;
import dev.aide.vm.VmRuntimeSourceBuilder;

public class NativeCompilationSession {
   private final NativeProtectionPipeline pipeline;
   private final NativeMethodRegistry methodRegistry;
   private final DataFlowGraphEmitter dfgEmitter;
   private final ObfuscatorConfig config;
   private final NativeSourceShardManager shardManager;
   private final NativeCodegenSupport codegenSupport;
   public Map<Label, Integer> labelIndices;
   public Map<LabelNode, Integer> labelNodeIndices;
   private final ThreadLocal<NativeCodegenSupport> threadLocalCodegen;
   public String currentMethodName;
   private final DataFlowVmEmitter dfvmEmitter;
   private final VmRuntimeSourceBuilder runtimeSourceBuilder;
   private final VFlagsVmEmitter vflagsEmitter;
   public List<TryCatchBlockNode> activeTryCatchBlocks;
   private final RegisterVmEmitter regVmEmitter;
   public String currentClassName;
   private final StackVmEmitter stackVmEmitter;
   public ClassMetadataEntry currentClassEntry;
   public Frame<BasicValue>[] currentFrames;

   private NativeCompilationSession(NativeCompilationSession nativeCompilationSession, boolean flag) {
      this.pipeline = nativeCompilationSession.pipeline;
      this.config = nativeCompilationSession.config;
      this.methodRegistry = nativeCompilationSession.methodRegistry;
      this.runtimeSourceBuilder = nativeCompilationSession.runtimeSourceBuilder;
      this.shardManager = nativeCompilationSession.shardManager;
      this.stackVmEmitter = nativeCompilationSession.stackVmEmitter;
      this.dfvmEmitter = nativeCompilationSession.dfvmEmitter;
      this.regVmEmitter = nativeCompilationSession.regVmEmitter;
      this.dfgEmitter = nativeCompilationSession.dfgEmitter;
      this.vflagsEmitter = nativeCompilationSession.vflagsEmitter;
      this.codegenSupport = nativeCompilationSession.codegenSupport;
      this.threadLocalCodegen = null;
   }

   public NativeCompilationSession(NativeProtectionPipeline nativeProtectionPipeline) {
      this.pipeline = nativeProtectionPipeline;
      this.config = nativeProtectionPipeline.getMain().getConfig();
      this.methodRegistry = new NativeMethodRegistry();
      this.runtimeSourceBuilder = new VmRuntimeSourceBuilder();
      this.shardManager = new NativeSourceShardManager(this, this.config);
      this.stackVmEmitter = new StackVmEmitter(
         this.config.getVmMaxRegisters(),
         this.config.getVmMaxBytecodeSize(),
         this.config.getVmPaddingMin(),
         this.config.getVmPaddingMax(),
         this.config.isVmPolymorphicDispatcherEnabled(),
         this.config.getPolymorphicSeedHash(),
         this.config.isVmEncryptedBytecodeEnabled(),
         this.config.isVmStackIntegrityChecksEnabled()
      );
//      LicenseHardwareBinding licenseHardwareBinding = LicenseHardwareBinding.computeSha256Hash(this.config.getLicenseKey(), this.config.getPolymorphicSeedHash());
//      this.stackVmEmitter.setLicenseSaltMask(licenseHardwareBinding.hardwareSaltHigh ^ licenseHardwareBinding.hardwareSaltLow);
//fucking shit
      this.dfvmEmitter = new DataFlowVmEmitter(
         this.config.getVmMaxRegisters(),
         this.config.getVmMaxBytecodeSize(),
         this.config.getVmPaddingMin(),
         this.config.getVmPaddingMax(),
         this.config.isVmPolymorphicDispatcherEnabled(),
         this.config.getPolymorphicSeedHash(),
         this.config.isVmEncryptedBytecodeEnabled(),
         this.config.isVmStackIntegrityChecksEnabled()
      );
      this.regVmEmitter = new RegisterVmEmitter(
         this.config.getVmMaxRegisters(),
         this.config.getVmMaxBytecodeSize(),
         this.config.getVmPaddingMin(),
         this.config.getVmPaddingMax(),
         this.config.isVmPolymorphicDispatcherEnabled(),
         this.config.getPolymorphicSeedHash(),
         this.config.isVmEncryptedBytecodeEnabled(),
         this.config.isVmStackIntegrityChecksEnabled()
      );
      this.dfgEmitter = new DataFlowGraphEmitter(this.config.getPolymorphicSeedHash(), this.config.isVmEncryptedBytecodeEnabled());
      this.vflagsEmitter = new VFlagsVmEmitter(this.config, this.config.getPolymorphicSeedHash());
      this.codegenSupport = new NativeCodegenSupport(this, this.config, this.shardManager, this.methodRegistry, this.stackVmEmitter, this.dfvmEmitter, this.regVmEmitter, this.dfgEmitter, this.vflagsEmitter);
      this.threadLocalCodegen = ThreadLocal.withInitial(() -> new NativeCompilationSession.MethodCompilationContext(this).getCodegenSupport());
      this.shardManager.setAntiDebugThresholds(this.codegenSupport.getAntiDebugThresholdTable());

      try {
         this.shardManager.initializeOutputFiles();
         this.shardManager.joinMemberHashKey(this.runtimeSourceBuilder.formatOutputText(), this.runtimeSourceBuilder.formatOutputTextAlt());
      } catch (IOException ioEx) {
         throw new RuntimeException("Failed to initialize C generator", ioEx);
      }
   }

   public NativeSourceShardManager getShardManager() {
      return this.shardManager;
   }

   public ObfuscatorConfig getConfig() {
      return this.config;
   }

   public NativeCodegenSupport getCodegenSupport() {
      return this.codegenSupport;
   }

   public void runWithFailurePath() {
      try {
         this.shardManager.computeFlushAndCloseShards(this.runtimeSourceBuilder.buildSingleTranslationUnitRuntimeSource(), this.methodRegistry.computeGroupEntriesByOwner(), this.methodRegistry.copyGroupEntries());
      } catch (IOException ioEx) {
         throw new RuntimeException("Failed to finalize C generation", ioEx);
      }
   }

   public NativeProtectionPipeline getPipeline() {
      return this.pipeline;
   }

   public NativeMethodRegistry getMethodRegistry() {
      return this.methodRegistry;
   }

   public VFlagsVmEmitter getVflagsEmitter() {
      return this.vflagsEmitter;
   }

   private NativeCodegenSupport currentThreadContext() {
      NativeCodegenSupport nativeCodegenSupport = this.threadLocalCodegen == null ? null : this.threadLocalCodegen.get();
      return nativeCodegenSupport == null ? this.codegenSupport : nativeCodegenSupport;
   }

   public VmRuntimeSourceBuilder getRuntimeSourceBuilder() {
      return this.runtimeSourceBuilder;
   }

   public String formatOutputText(ClassMetadataEntry context, MethodAccessFlags output) {
      String name = context.getName();
      String text = name;

      for (Entry entry : this.pipeline.getStringMappings().entrySet()) {
         if (((String)entry.getValue()).equals(name)) {
            text = (String)entry.getKey();
            break;
         }
      }

      String textAlt = this.config.config$getEncryptionMasterName();
      String textNext = this.config.getEncryptionServiceInternalName();
      boolean flag = text.equals(textAlt)
         || name.equals(textAlt)
         || text.equals(textNext)
         || name.equals(textNext)
         || text.startsWith(textAlt + Main.runtimeMemberNames[3])
         || name.startsWith(textAlt + Main.runtimeMemberNames[3]);
      if (flag) {
         AideLogger.debug("Skipping service class: {}", name);
         return null;
      } else {
         return this.currentThreadContext().formatOutputText(context, output);
      }
   }

   public RegisterVmEmitter getRegVmEmitter() {
      return this.regVmEmitter;
   }

   public StackVmEmitter getStackVmEmitter() {
      return this.stackVmEmitter;
   }

   public void renderThroughDelegate(ClassMetadataEntry context, MethodAccessFlags output, String text, String textArg, String text2, boolean flag) {
      this.currentThreadContext().renderTextWithFallback(context, output, text, textArg, text2, flag);
   }

   public DataFlowVmEmitter getDfvmEmitter() {
      return this.dfvmEmitter;
   }

   public DataFlowGraphEmitter getDfgEmitter() {
      return this.dfgEmitter;
   }

   public Map<String, String> formatOutputText() {
      return this.pipeline.getStringMappings();
   }

   private static final class MethodCompilationContext extends NativeCompilationSession {
      private final NativeCodegenSupport codegenSupport;

      private MethodCompilationContext(NativeCompilationSession nativeCompilationSession) {
         super(nativeCompilationSession, true);
         this.codegenSupport = nativeCompilationSession.codegenSupport.copyWithSharedState(this);
      }

      public NativeCodegenSupport getCodegenSupport() {
         return this.codegenSupport;
      }
   }

   /* Recovered signature: body stripped from the protected build. */
   }
