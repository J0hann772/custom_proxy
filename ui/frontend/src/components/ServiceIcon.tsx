import { AppWindow, ArrowLeftRight, Globe, Terminal } from "lucide-react";
import antigravityLogo from "../assets/icons/antigravity-color.svg";
import claudeLogo from "../assets/icons/claude-color.svg";
import cursorLogo from "../assets/icons/cursor.svg";
import geminiLogo from "../assets/icons/gemini-color.svg";
import openaiLogo from "../assets/icons/openai.svg";
import type { RoutingRule } from "../types";

interface AppIconProps {
  hint?: string;
  iconUrl?: string;
  category?: string;
  isSystem?: boolean;
  size?: number;
  preferExeIcon?: boolean;
}

export function AppIcon({
  hint = "",
  iconUrl,
  category,
  isSystem = false,
  size = 16,
  preferExeIcon = false
}: AppIconProps) {
  const key = hint.toLowerCase();
  const imgStyle = {
    width: size,
    height: size,
    flexShrink: 0,
    display: "block" as const,
    objectFit: "contain" as const,
    borderRadius: 3
  };

  if (preferExeIcon && iconUrl) {
    return <img src={iconUrl} alt="" style={imgStyle} />;
  }

  if (key.includes("antigravity")) {
    return <img src={antigravityLogo} alt="Antigravity" style={imgStyle} />;
  }
  if (key.includes("claude") || key.includes("anthropic")) {
    return <img src={claudeLogo} alt="Claude" style={imgStyle} />;
  }
  if (key.includes("chatgpt") || key.includes("openai")) {
    return <img src={openaiLogo} alt="OpenAI" style={imgStyle} />;
  }
  if (key.includes("gemini")) {
    return <img src={geminiLogo} alt="Gemini" style={imgStyle} />;
  }
  if (key.includes("cursor")) {
    return <img src={cursorLogo} alt="Cursor" style={imgStyle} />;
  }

  if (iconUrl) {
    return <img src={iconUrl} alt="" style={imgStyle} />;
  }

  if (isSystem) {
    return <ArrowLeftRight size={size} strokeWidth={1.6} color="var(--text-muted)" style={{ flexShrink: 0 }} />;
  }
  if (category === "cli") {
    return <Terminal size={size} strokeWidth={1.6} color="var(--text-muted)" style={{ flexShrink: 0 }} />;
  }
  if (category === "browser") {
    return <Globe size={size} strokeWidth={1.6} color="var(--text-muted)" style={{ flexShrink: 0 }} />;
  }
  return <AppWindow size={size} strokeWidth={1.6} color="var(--text-muted)" style={{ flexShrink: 0 }} />;
}

interface Props {
  rule: RoutingRule;
  iconUrl?: string;
  size?: number;
}

export function ServiceIcon({ rule, iconUrl, size = 16 }: Props) {
  const hint = `${rule.id} ${rule.name} ${rule.targets.ai_pack || ""}`;
  return (
    <AppIcon
      hint={hint}
      iconUrl={iconUrl}
      isSystem={rule.source === "system"}
      size={size}
    />
  );
}
