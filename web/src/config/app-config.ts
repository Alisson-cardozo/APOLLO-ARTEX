import { t } from "@/i18n";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Apollo ARTEX",
  tagline: "CYBER COMMAND CONSOLE",
  version: packageJson.version,
  copyright: `© ${currentYear}, Apollo ARTEX.`,
  meta: {
    title: t("Apollo ARTEX — Console Autônomo de Segurança"),
    description: t("Plataforma de auditoria e testes de segurança orientada por agentes de IA"),
  },
};
