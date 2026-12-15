package main

import (
	"fmt"
	"text/tabwriter"

	"apifuzz/internal/generator"
	"apifuzz/internal/model"
	"apifuzz/internal/spec"

	"github.com/spf13/cobra"
)

// listDescriptionWidth is the maximum description width shown by list.
const listDescriptionWidth = 80

type listOptions struct {
	specPath string
	seed     uint64
	category string
}

func newListCmd() *cobra.Command {
	var o listOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List generated case IDs without sending anything",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, o)
		},
	}

	cmd.Flags().StringVar(&o.specPath, "spec", "", "path to the OpenAPI spec (required)")
	cmd.Flags().Uint64Var(&o.seed, "seed", 0, "generation seed")
	cmd.Flags().StringVar(&o.category, "category", "", "only list one category (or all)")
	_ = cmd.MarkFlagRequired("spec")
	return cmd
}

func runList(cmd *cobra.Command, o listOptions) error {
	categories := make(map[model.Category]bool, len(allCategories))
	if o.category == "" {
		for _, cat := range allCategories {
			categories[cat] = true
		}
	} else {
		parsed, err := parseCategories(o.category)
		if err != nil {
			return err
		}
		categories = parsed
	}

	endpoints, err := spec.Load(o.specPath)
	if err != nil {
		return err
	}
	cases := generator.GenerateAll(endpoints, o.seed)
	cases = filterCases(cases, categories, "")

	out := cmd.OutOrStdout()
	if len(cases) == 0 {
		fmt.Fprintln(out, "no cases")
		return nil
	}

	tw := tabwriter.NewWriter(out, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "CASE ID\tCATEGORY\tDESCRIPTION")
	for _, c := range cases {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", c.ID, c.Category, truncateText(c.Description, listDescriptionWidth))
	}
	return tw.Flush()
}
