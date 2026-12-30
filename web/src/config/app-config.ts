import { t } from "@/i18n";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Olho de Zeus",
  tagline: "CYBER COMMAND CONSOLE",
  version: packageJson.version,
  copyright: `© ${currentYear}, Olho de Zeus.`,
  meta: {
    title: t("Olho de Zeus — Console Autônomo de Segurança"),
    description: t("Plataforma de auditoria e testes de segurança orientada por agentes de IA"),
  },
};
