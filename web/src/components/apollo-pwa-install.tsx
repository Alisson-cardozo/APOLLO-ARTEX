"use client";

import * as React from "react";

import { CheckCircle2, Download, Monitor, Share, Smartphone } from "lucide-react";

import { ApolloLogo } from "@/components/apollo-logo";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: "accepted" | "dismissed"; platform: string }>;
}

let deferredPromptGlobal: BeforeInstallPromptEvent | null = null;
const promptListeners = new Set<() => void>();

function notifyPromptListeners() {
  for (const fn of promptListeners) fn();
}

export function ApolloPwaRegistrar() {
  React.useEffect(() => {
    if (typeof window === "undefined") return;

    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => undefined);
    }

    const onBeforeInstall = (event: Event) => {
      event.preventDefault();
      deferredPromptGlobal = event as BeforeInstallPromptEvent;
      notifyPromptListeners();
    };

    const onInstalled = () => {
      deferredPromptGlobal = null;
      notifyPromptListeners();
    };

    window.addEventListener("beforeinstallprompt", onBeforeInstall);
    window.addEventListener("appinstalled", onInstalled);
    return () => {
      window.removeEventListener("beforeinstallprompt", onBeforeInstall);
      window.removeEventListener("appinstalled", onInstalled);
    };
  }, []);

  return null;
}

function isStandaloneMode(): boolean {
  if (typeof window === "undefined") return false;
  const mq = window.matchMedia?.("(display-mode: standalone)")?.matches;
  const iosStandalone = (window.navigator as Navigator & { standalone?: boolean }).standalone === true;
  return Boolean(mq || iosStandalone);
}

function isIOSDevice(): boolean {
  if (typeof navigator === "undefined") return false;
  return /iphone|ipad|ipod/i.test(navigator.userAgent);
}

export function ApolloPwaInstallButton({ compact = false }: { readonly compact?: boolean }) {
  const [installed, setInstalled] = React.useState(false);
  const [hasNativePrompt, setHasNativePrompt] = React.useState(false);
  const [dialogOpen, setDialogOpen] = React.useState(false);
  const [installing, setInstalling] = React.useState(false);

  React.useEffect(() => {
    setInstalled(isStandaloneMode());
    setHasNativePrompt(Boolean(deferredPromptGlobal));

    const sync = () => {
      setInstalled(isStandaloneMode());
      setHasNativePrompt(Boolean(deferredPromptGlobal));
    };
    promptListeners.add(sync);
    return () => {
      promptListeners.delete(sync);
    };
  }, []);

  if (installed) return null;

  async function handleInstallClick() {
    if (deferredPromptGlobal) {
      setInstalling(true);
      try {
        await deferredPromptGlobal.prompt();
        const choice = await deferredPromptGlobal.userChoice;
        if (choice.outcome === "accepted") {
          deferredPromptGlobal = null;
          setInstalled(true);
          notifyPromptListeners();
        }
      } catch {
        setDialogOpen(true);
      } finally {
        setInstalling(false);
      }
      return;
    }
    setDialogOpen(true);
  }

  const ios = isIOSDevice();

  return (
    <>
      <Button
        type="button"
        variant="outline"
        size="sm"
        disabled={installing}
        onClick={() => void handleInstallClick()}
        title="Instalar aplicativo Apollo ARTEX no celular ou computador"
        className="h-8 gap-1.5 border-primary/35 bg-primary/10 text-xs text-primary hover:bg-primary/20 hover:text-primary"
      >
        <Download className="size-3.5" />
        <span className={compact ? "hidden lg:inline" : "hidden sm:inline"}>
          {hasNativePrompt ? "Instalar App" : "Baixar App"}
        </span>
      </Button>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="max-w-md border-primary/30 bg-card/95 backdrop-blur-xl">
          <DialogHeader>
            <div className="mb-2 flex items-center gap-3">
              <ApolloLogo className="size-11" />
              <div>
                <DialogTitle className="font-semibold text-base text-foreground">
                  Instalar App — Apollo ARTEX
                </DialogTitle>
                <DialogDescription className="text-xs text-muted-foreground">
                  Use o console em tela cheia como aplicativo nativo no celular ou PC.
                </DialogDescription>
              </div>
            </div>
          </DialogHeader>

          <div className="space-y-3 text-xs">
            <div className="rounded-xl border border-primary/25 bg-background/70 p-3.5">
              <div className="flex items-center gap-2 font-semibold text-foreground">
                <Smartphone className="size-4 text-primary" />
                Android (Chrome / Edge / Samsung)
              </div>
              <ol className="mt-2 list-decimal space-y-1 pl-4 text-muted-foreground leading-relaxed">
                <li>
                  Toque no menu <strong className="text-foreground">⋮</strong> no canto superior direito do navegador.
                </li>
                <li>
                  Escolha <strong className="text-primary">Instalar aplicativo</strong> ou{" "}
                  <strong className="text-foreground">Adicionar à tela inicial</strong>.
                </li>
                <li>Confirme e abra o ícone do Apollo ARTEX direto da sua tela inicial.</li>
              </ol>
            </div>

            <div
              className={
                ios
                  ? "rounded-xl border border-primary bg-primary/10 p-3.5"
                  : "rounded-xl border border-primary/25 bg-background/70 p-3.5"
              }
            >
              <div className="flex items-center gap-2 font-semibold text-foreground">
                <Share className="size-4 text-primary" />
                iPhone / iPad (Safari)
              </div>
              <ol className="mt-2 list-decimal space-y-1 pl-4 text-muted-foreground leading-relaxed">
                <li>
                  Abra o painel no <strong className="text-foreground">Safari</strong> e toque no botão{" "}
                  <strong className="text-foreground">Compartilhar</strong> (ícone da seta para cima).
                </li>
                <li>
                  Role para baixo e toque em <strong className="text-primary">Adicionar à Tela de Início</strong>.
                </li>
                <li>Toque em Adicionar para abrir o Apollo ARTEX em modo app tela cheia.</li>
              </ol>
            </div>

            <div className="rounded-xl border border-border/70 bg-background/60 p-3">
              <div className="flex items-center gap-2 font-semibold text-foreground">
                <Monitor className="size-4 text-primary" />
                Computador (Chrome / Edge)
              </div>
              <p className="mt-1 text-muted-foreground leading-relaxed">
                Clique no ícone de <strong className="text-foreground">Instalar</strong> na barra de endereço do Chrome
                ou Edge para criar o atalho de aplicativo na Área de Trabalho.
              </p>
            </div>

            <div className="flex items-start gap-2 rounded-lg border border-primary/20 bg-primary/5 px-3 py-2 text-[11px] text-muted-foreground">
              <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-primary" />
              <span>
                Para instalar pelo celular em uma VPS ou servidor na rede, acesse via <strong className="text-foreground">HTTPS</strong> (os navegadores exigem HTTPS ou localhost para o botão de instalação direta).
              </span>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}
