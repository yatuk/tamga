import { LinkButton } from "@/components/console/link-button";
import { PageHead } from "@/components/console/page";

export default function DashboardNotFound() {
  return (
    <PageHead title="There is no page here" lede="The address does not match a page of the console. It may have been renamed, or mistyped.">
      <LinkButton href="/dashboard" kind="primary" size="sm">
        Go to the overview
      </LinkButton>
    </PageHead>
  );
}
