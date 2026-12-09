import React from 'react';
import { Lock, Shield, HardDrive, FileCheck } from 'lucide-react';

export const SettingsPage: React.FC = () => {
  const items = [
    {
      icon: Lock,
      title: 'Strict Read-Only Forensic Policy',
      desc: 'SentinelFS opens all uploaded disk images and local Windows drives exclusively in binary read-only mode. It never mounts images, modifies partition tables, or writes to evidence files.',
    },
    {
      icon: Shield,
      title: 'Non-Destructive Encryption Inspection',
      desc: 'Detects BitLocker (-FVE-FS-) and LUKS (v1/v2) header metadata signatures only. SentinelFS never attempts decryption, key extraction, or password recovery.',
    },
    {
      icon: HardDrive,
      title: 'Supported Formats & Streaming Limits',
      desc: 'Accepts RAW (.img, .raw) and DD (.dd) disk images up to 2 GiB, plus direct Windows physical/logical drives (with Administrator privileges). Data is inspected via random-access seeks.',
    },
    {
      icon: FileCheck,
      title: 'Integrity Verification Scope',
      desc: 'SHA-256 digests are computed during upload and re-verified after analysis. Hashing confirms file immutability within SentinelFS, not external chain of custody.',
    },
  ];

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-2xl font-semibold text-zinc-100 tracking-tight">
          System Policy &amp; Settings
        </h1>
        <p className="text-sm text-zinc-400 mt-1">
          Forensic boundaries, supported image formats, and evidence handling guarantees.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {items.map((item) => {
          const Icon = item.icon;
          return (
            <div
              key={item.title}
              className="rounded-2xl glass-card glass-card-interactive p-5 space-y-2.5"
            >
              <div className="flex items-center gap-2.5 text-zinc-100 font-semibold text-sm">
                <div className="p-2 rounded-lg bg-emerald-500/15 border border-emerald-400/20 text-emerald-300">
                  <Icon className="h-4 w-4" />
                </div>
                <span>{item.title}</span>
              </div>
              <p className="text-xs text-zinc-400 leading-relaxed">{item.desc}</p>
            </div>
          );
        })}
      </div>
    </div>
  );
};
