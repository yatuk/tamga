"use client";

import type { ComponentProps } from "react";
import NextLink from "next/link";
import { Button } from "@carbon/react";

type LinkButtonProps = Omit<ComponentProps<typeof Button>, "as" | "href"> & { href: string };

/**
 * A Carbon button that is a Next link. Server components cannot pass the link
 * component to Button as a prop, because a function cannot cross into a client
 * component, so the pairing is made here, on the client side of the boundary.
 */
export function LinkButton(props: LinkButtonProps) {
  return <Button as={NextLink} {...props} />;
}
