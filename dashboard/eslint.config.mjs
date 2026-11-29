import nextCoreWebVitals from "eslint-config-next/core-web-vitals";
import nextTypescript from "eslint-config-next/typescript";

// Ban hardcoded color literals (hex, rgb/hsl/oklch functions) so components
// are forced to use the tokens in app/tamga.css.
const noHardcodedColor = {
  meta: {
    type: "problem",
    docs: {
      description: "Disallow hardcoded color literals in favor of design tokens",
    },
    messages: {
      hardcodedColor:
        "Hardcoded color: use a token from app/tamga.css (--tamga-*, --cds-*) instead.",
    },
  },
  create(context) {
    const COLOR_RE =
      /(#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(|oklch\(|oklab\(|lab\(|lch\(|hwb\(|color\()/;
    function check(node, value) {
      if (typeof value === "string" && COLOR_RE.test(value)) {
        context.report({ node, messageId: "hardcodedColor" });
      }
    }
    return {
      Literal(node) {
        check(node, node.value);
      },
      TemplateElement(node) {
        check(node, node.value?.cooked);
      },
    };
  },
};

const eslintConfig = [
  ...nextCoreWebVitals,
  ...nextTypescript,
  {
    plugins: {
      tamga: { rules: { "no-hardcoded-color": noHardcodedColor } },
    },
    rules: {
      "@typescript-eslint/no-unused-vars": ["warn", {
        argsIgnorePattern: "^_",
        varsIgnorePattern: "^_",
      }],
      "@typescript-eslint/no-explicit-any": "warn",
      "react-hooks/exhaustive-deps": "warn",
      // eslint-plugin-react-hooks 7 (shipped with eslint-config-next 16) added
      // compiler-based rules. Existing code trips them; they stay visible as
      // warnings until those components are reworked.
      "react-hooks/set-state-in-effect": "warn",
      "react-hooks/refs": "warn",
      "react-hooks/immutability": "warn",
      "react-hooks/use-memo": "warn",
      "react/no-unescaped-entities": "off",
      "tamga/no-hardcoded-color": "warn",
      "jsx-a11y/alt-text": "warn",
      "jsx-a11y/aria-props": "warn",
      "jsx-a11y/aria-proptypes": "warn",
      "jsx-a11y/click-events-have-key-events": "warn",
      "jsx-a11y/no-static-element-interactions": "warn",
      "jsx-a11y/iframe-has-title": "warn",
      "jsx-a11y/label-has-associated-control": "warn",
    },
  },
];

export default eslintConfig;
