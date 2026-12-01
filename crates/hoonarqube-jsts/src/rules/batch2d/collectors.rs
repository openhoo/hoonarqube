// Residual rule machinery for 'batch2d' (extracted from lib.rs).
use crate::rules::batch2d::s3512_es_idioms::EsIdiomCollector;
use crate::rules::shared::duplicated_key_name;
use crate::support::IssueSink;
use crate::support::LineIndex;
use crate::support::binding_identifier_name;
use crate::support::property_key_name;
use oxc_allocator::ArenaVec;
use oxc_ast::AstKind;
use oxc_ast::ast::ArrowFunctionExpression;
use oxc_ast::ast::BinaryExpression;
use oxc_ast::ast::BlockStatement;
use oxc_ast::ast::BreakStatement;
use oxc_ast::ast::CallExpression;
use oxc_ast::ast::Class;
use oxc_ast::ast::ClassElement;
use oxc_ast::ast::ConditionalExpression;
use oxc_ast::ast::ContinueStatement;
use oxc_ast::ast::Declaration;
use oxc_ast::ast::DoWhileStatement;
use oxc_ast::ast::ExportDeclaration;
use oxc_ast::ast::ExportDefaultDeclaration;
use oxc_ast::ast::ExportDefaultDeclarationKind;
use oxc_ast::ast::ExportNamedDeclaration;
use oxc_ast::ast::Expression;
use oxc_ast::ast::ForInStatement;
use oxc_ast::ast::ForOfStatement;
use oxc_ast::ast::ForStatement;
use oxc_ast::ast::FormalParameters;
use oxc_ast::ast::Function;
use oxc_ast::ast::FunctionBody;
use oxc_ast::ast::IfStatement;
use oxc_ast::ast::LogicalExpression;
use oxc_ast::ast::LogicalOperator;
use oxc_ast::ast::MemberExpression;
use oxc_ast::ast::MethodDefinition;
use oxc_ast::ast::MethodDefinitionKind;
use oxc_ast::ast::NewExpression;
use oxc_ast::ast::ObjectExpression;
use oxc_ast::ast::ObjectPropertyKind;
use oxc_ast::ast::PropertyKind;
use oxc_ast::ast::ReturnStatement;
use oxc_ast::ast::Statement;
use oxc_ast::ast::StaticBlock;
use oxc_ast::ast::SwitchStatement;
use oxc_ast::ast::TSAccessibility;
use oxc_ast::ast::TryStatement;
use oxc_ast::ast::WhileStatement;
use oxc_ast_visit::Visit;
use oxc_ast_visit::walk::walk_block_statement;
use oxc_ast_visit::walk::walk_function;
use oxc_ast_visit::walk::walk_function_body;
use oxc_ast_visit::walk::walk_program;
use oxc_ast_visit::walk::walk_static_block;
use oxc_ast_visit::walk::{
    walk_arrow_function_expression, walk_binary_expression, walk_break_statement,
    walk_call_expression, walk_class, walk_conditional_expression, walk_continue_statement,
    walk_declaration, walk_do_while_statement, walk_export_declaration,
    walk_export_default_declaration, walk_export_default_declaration_kind,
    walk_export_named_declaration, walk_expression, walk_for_in_statement, walk_for_of_statement,
    walk_for_statement, walk_formal_parameters, walk_if_statement, walk_logical_expression,
    walk_member_expression, walk_method_definition, walk_new_expression, walk_object_expression,
    walk_statements, walk_try_statement, walk_while_statement,
};
use oxc_semantic::Semantic;
use oxc_span::{GetSpan, Span};
use oxc_syntax::scope::ScopeFlags;
use std::collections::BTreeSet;

/// Collects `return` statements outside nested functions, split into
/// value-carrying and bare returns (`S3796`, `S3801`, `S6635`).
#[derive(Default)]
pub(crate) struct ReturnMixScanner {
    pub(crate) valued_spans: Vec<Span>,
    pub(crate) bare_spans: Vec<Span>,
}

impl<'a> Visit<'a> for ReturnMixScanner {
    fn visit_return_statement(&mut self, it: &ReturnStatement<'a>) {
        if it.argument.is_some() {
            self.valued_spans.push(it.span());
        } else {
            self.bare_spans.push(it.span());
        }
    }

    fn visit_expression(&mut self, it: &Expression<'a>) {
        if !matches!(
            it,
            Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
        ) {
            walk_expression(self, it);
        }
    }

    fn visit_declaration(&mut self, it: &Declaration<'a>) {
        if !matches!(it, Declaration::FunctionDeclaration(_)) {
            walk_declaration(self, it);
        }
    }

    fn visit_method_definition(&mut self, _it: &MethodDefinition<'a>) {}

    fn visit_static_block(&mut self, _it: &StaticBlock<'a>) {}
}

/// Computes the cognitive (`S3776`) and cyclomatic (`S1541`) complexity of
/// one function unit. Nesting weights follow the Sonar model: control-flow
/// structures add `1 + nesting`, while `else if` links and plain `else`
/// branches add a flat `+1`. Nested function units are excluded entirely.
/// For cognitive complexity only `&&` operators count — `||` and `??` are
/// short-circuit/default-value idioms the reference scorer ignores — and a
/// run of `&&` counts once per operator change in the flattened chain.
/// Cyclomatic complexity instead counts every `&&`/`||`/`??` occurrence,
/// each tested `case`, ternaries, loops, and `if`s — but not `catch`
/// clauses, which the reference cyclomatic scorer does not count.
#[derive(Default)]
pub(crate) struct ComplexityWalker {
    pub(crate) cognitive: u32,
    pub(crate) cyclomatic: u32,
    nesting: u32,
    /// Operator preceding the current logical expression in the flattened
    /// in-order chain; `None` at a chain head. Chain members arrive through
    /// `visit_operand`, so every logical expression seen by
    /// `visit_expression` starts a fresh chain.
    logic_prev: Option<LogicalOperator>,
}

impl<'a> Visit<'a> for ComplexityWalker {
    fn visit_if_statement(&mut self, it: &IfStatement<'a>) {
        self.process_if(it, false);
    }

    fn visit_for_statement(&mut self, it: &ForStatement<'a>) {
        if let Some(init) = &it.init {
            self.visit_for_statement_init(init);
        }
        if let Some(test) = &it.test {
            self.visit_expression(test);
        }
        if let Some(update) = &it.update {
            self.visit_expression(update);
        }
        self.enter_nested(|walker| walker.visit_statement(&it.body));
    }

    fn visit_for_in_statement(&mut self, it: &ForInStatement<'a>) {
        self.visit_for_statement_left(&it.left);
        self.visit_expression(&it.right);
        self.enter_nested(|walker| walker.visit_statement(&it.body));
    }

    fn visit_for_of_statement(&mut self, it: &ForOfStatement<'a>) {
        self.visit_for_statement_left(&it.left);
        self.visit_expression(&it.right);
        self.enter_nested(|walker| walker.visit_statement(&it.body));
    }

    fn visit_while_statement(&mut self, it: &WhileStatement<'a>) {
        self.visit_expression(&it.test);
        self.enter_nested(|walker| walker.visit_statement(&it.body));
    }

    fn visit_do_while_statement(&mut self, it: &DoWhileStatement<'a>) {
        self.enter_nested(|walker| walker.visit_statement(&it.body));
        self.visit_expression(&it.test);
    }

    fn visit_switch_statement(&mut self, it: &SwitchStatement<'a>) {
        // One structural increment here; `enter_nested` would double-count
        // the switch head and add a spurious cyclomatic point beyond the
        // case clauses that SonarQube's JS/TS definition counts.
        self.cognitive += 1 + self.nesting;
        let tested_cases = it.cases.iter().filter(|case| case.test.is_some()).count();
        self.cyclomatic += u32::try_from(tested_cases).unwrap_or(u32::MAX);
        self.visit_expression(&it.discriminant);
        let saved = self.nesting;
        self.nesting += 1;
        self.visit_switch_cases(&it.cases);
        self.nesting = saved;
    }

    fn visit_try_statement(&mut self, it: &TryStatement<'a>) {
        for statement in &it.block.body {
            self.visit_statement(statement);
        }
        if let Some(handler) = &it.handler {
            // `catch` is a structural cognitive increment; the reference
            // cyclomatic scorer does not count it as a decision point.
            self.cognitive += 1 + self.nesting;
            let saved = self.nesting;
            self.nesting += 1;
            self.visit_catch_clause(handler);
            self.nesting = saved;
        }
        if let Some(finalizer) = &it.finalizer {
            for statement in &finalizer.body {
                self.visit_statement(statement);
            }
        }
    }

    fn visit_conditional_expression(&mut self, it: &ConditionalExpression<'a>) {
        self.cognitive += 1 + self.nesting;
        self.cyclomatic += 1;
        self.visit_expression(&it.test);
        let saved = self.nesting;
        self.nesting += 1;
        self.visit_expression(&it.consequent);
        self.visit_expression(&it.alternate);
        self.nesting = saved;
    }

    fn visit_logical_expression(&mut self, it: &LogicalExpression<'a>) {
        self.cyclomatic += 1;
        // Cognitive: only `&&` counts, once per operator change in the
        // flattened chain (SonarJS JS-272: `||`/`??` are short-circuit and
        // default-value idioms that add no cognitive weight).
        self.visit_operand(&it.left);
        if it.operator == LogicalOperator::And && self.logic_prev != Some(LogicalOperator::And) {
            self.cognitive += 1;
        }
        self.logic_prev = Some(it.operator);
        self.visit_operand(&it.right);
    }

    fn visit_break_statement(&mut self, it: &BreakStatement<'a>) {
        if it.label.is_some() {
            self.cognitive += 1;
        }
        walk_break_statement(self, it);
    }

    fn visit_continue_statement(&mut self, it: &ContinueStatement<'a>) {
        if it.label.is_some() {
            self.cognitive += 1;
        }
        walk_continue_statement(self, it);
    }

    fn visit_expression(&mut self, it: &Expression<'a>) {
        match it {
            Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_) => {}
            // A logical expression reached here is always a chain head:
            // nested logicals arrive through `visit_operand` instead.
            Expression::LogicalExpression(inner) => {
                let previous = self.logic_prev.take();
                self.visit_logical_expression(inner);
                self.logic_prev = previous;
            }
            _ => walk_expression(self, it),
        }
    }

    fn visit_declaration(&mut self, it: &Declaration<'a>) {
        if !matches!(it, Declaration::FunctionDeclaration(_)) {
            walk_declaration(self, it);
        }
    }

    fn visit_method_definition(&mut self, _it: &MethodDefinition<'a>) {}

    fn visit_static_block(&mut self, _it: &StaticBlock<'a>) {}
}

impl ComplexityWalker {
    /// One `if` increment; `else if` links and plain `else` branches are
    /// flat `+1` increments without extra nesting weight, matching the
    /// reference scorer's `addComplexity` on `else if`/`else` tokens.
    fn process_if(&mut self, it: &IfStatement<'_>, else_if: bool) {
        if else_if {
            self.cognitive += 1;
        } else {
            self.cognitive += 1 + self.nesting;
        }
        self.cyclomatic += 1;
        self.visit_expression(&it.test);
        let saved = self.nesting;
        self.nesting += 1;
        self.visit_statement(&it.consequent);
        self.nesting = saved;
        match &it.alternate {
            Some(Statement::IfStatement(inner)) => self.process_if(inner, true),
            Some(alternate) => {
                self.cognitive += 1;
                self.nesting += 1;
                self.visit_statement(alternate);
                self.nesting = saved;
            }
            None => {}
        }
    }

    /// Walks one operand of a logical chain: nested logical expressions
    /// extend the chain in-order, anything else is walked with the chain
    /// state suspended so contained logicals start their own chains.
    fn visit_operand(&mut self, expression: &Expression<'_>) {
        if let Expression::LogicalExpression(inner) = crate::support::unparenthesized(expression) {
            self.visit_logical_expression(inner);
        } else {
            let saved = self.logic_prev;
            self.visit_expression(expression);
            self.logic_prev = saved;
        }
    }

    /// Walks one loop-like construct: `1 + nesting` increments with all
    /// body contents nested one level deeper.
    fn enter_nested(&mut self, walk_children: impl FnOnce(&mut Self)) {
        self.cognitive += 1 + self.nesting;
        self.cyclomatic += 1;
        let saved = self.nesting;
        self.nesting += 1;
        walk_children(self);
        self.nesting = saved;
    }
}

/// `S3776`, `S1541`, `S3801`, and `S3796` in one traversal. Every function
/// unit is measured on entry; nested units are measured separately when the
/// descent reaches them.
pub(crate) struct FunctionMetricsCollector<'index> {
    pub(crate) cognitive_complexity_threshold: u32,
    pub(crate) tokens: &'index [oxc_parser::Token],
    pub(crate) property_function_anchor: Option<Span>,
    pub(crate) sink: IssueSink<'index>,
    pub(crate) array_call_spans: BTreeSet<u32>,
}

impl<'a> Visit<'a> for FunctionMetricsCollector<'_> {
    fn visit_expression(&mut self, it: &Expression<'a>) {
        if let Expression::FunctionExpression(function) = it {
            let exempt = function.generator;
            let anchor = function.id.as_ref().map_or(function.span(), |id| id.span);
            let cognitive_anchor = self
                .property_function_anchor
                .take()
                .unwrap_or_else(|| self.function_keyword_span(function.span));
            self.analyze_function(function, anchor, cognitive_anchor, exempt, |collector| {
                walk_expression(collector, it);
            });
        } else {
            walk_expression(self, it);
        }
    }

    fn visit_declaration(&mut self, it: &Declaration<'a>) {
        if let Declaration::FunctionDeclaration(function) = it {
            let exempt = function.generator;
            let anchor = function.id.as_ref().map_or(function.span(), |id| id.span);
            let cognitive_anchor = function
                .id
                .as_ref()
                .map_or_else(|| self.function_keyword_span(function.span), |id| id.span);
            self.analyze_function(function, anchor, cognitive_anchor, exempt, |collector| {
                walk_declaration(collector, it);
            });
        } else {
            walk_declaration(self, it);
        }
    }
    fn visit_export_default_declaration_kind(&mut self, it: &ExportDefaultDeclarationKind<'a>) {
        // `export default function` carries the function through the module
        // declaration path, so `visit_declaration`/`visit_expression` never
        // see it; measure it here like any other function unit.
        if let ExportDefaultDeclarationKind::FunctionDeclaration(function) = it {
            let exempt = function.generator;
            let anchor = function.id.as_ref().map_or(function.span(), |id| id.span);
            let cognitive_anchor = function
                .id
                .as_ref()
                .map_or_else(|| self.function_keyword_span(function.span), |id| id.span);
            self.analyze_function(function, anchor, cognitive_anchor, exempt, |collector| {
                walk_export_default_declaration_kind(collector, it);
            });
        } else {
            walk_export_default_declaration_kind(self, it);
        }
    }

    fn visit_method_definition(&mut self, it: &MethodDefinition<'a>) {
        let exempt = it.kind != MethodDefinitionKind::Method || it.value.generator;
        self.analyze_function(
            &it.value,
            it.key.span(),
            it.key.span(),
            exempt,
            |collector| {
                walk_method_definition(collector, it);
            },
        );
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        let cognitive_anchor = self.arrow_token_span(it);
        if let Some(body) = it.body.as_function_body() {
            self.report_unit(body, it.span(), cognitive_anchor, false);
        } else {
            self.report_expression_unit(it.body.to_expression(), it.span(), cognitive_anchor);
        }
        walk_arrow_function_expression(self, it);
    }

    fn visit_object_property(&mut self, it: &oxc_ast::ast::ObjectProperty<'a>) {
        self.visit_property_key(&it.key);
        let previous = self.property_function_anchor;
        if matches!(
            crate::support::unparenthesized(&it.value),
            Expression::FunctionExpression(_)
        ) {
            self.property_function_anchor = Some(it.key.span());
        }
        self.visit_expression(&it.value);
        self.property_function_anchor = previous;
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        self.check_s3796_call_expression(it);
        walk_call_expression(self, it);
    }
}

impl FunctionMetricsCollector<'_> {
    fn function_keyword_span(&self, span: Span) -> Span {
        self.tokens
            .iter()
            .find(|token| {
                token.start() >= span.start
                    && token.end() <= span.end
                    && token.kind() == oxc_parser::Kind::Function
            })
            .map_or(span, |token| Span::new(token.start(), token.end()))
    }

    fn arrow_token_span(&self, arrow: &ArrowFunctionExpression<'_>) -> Span {
        self.tokens
            .iter()
            .rev()
            .find(|token| {
                token.start() >= arrow.span.start
                    && token.end() <= arrow.body.span().start
                    && token.kind() == oxc_parser::Kind::Arrow
            })
            .map_or(arrow.span, |token| Span::new(token.start(), token.end()))
    }

    /// Measures one function-like unit, then descends into its subtree.
    fn analyze_function(
        &mut self,
        function: &Function<'_>,
        anchor: Span,
        cognitive_anchor: Span,
        exempt_mixed_returns: bool,
        walk_children: impl FnOnce(&mut Self),
    ) {
        if let Some(body) = &function.body {
            self.report_unit(body, anchor, cognitive_anchor, exempt_mixed_returns);
        }
        walk_children(self);
    }

    /// Measures a statement-list unit; `mixed` carries precomputed return
    /// information when the caller wants `S3801` checked.
    fn report_unit(
        &mut self,
        body: &FunctionBody<'_>,
        anchor: Span,
        cognitive_anchor: Span,
        exempt_mixed_returns: bool,
    ) {
        // Cyclomatic complexity starts at 1 (the single entry path).
        let mut walker = ComplexityWalker {
            cyclomatic: 1,
            ..ComplexityWalker::default()
        };
        for statement in &body.statements {
            walker.visit_statement(statement);
        }
        self.report_complexity(&walker, anchor, cognitive_anchor);
        if !exempt_mixed_returns {
            self.check_mixed_returns(body, anchor);
        }
    }

    /// Measures an expression-bodied arrow (no `S3801`: it always yields).
    fn report_expression_unit(
        &mut self,
        expression: &Expression<'_>,
        anchor: Span,
        cognitive_anchor: Span,
    ) {
        let mut walker = ComplexityWalker {
            cyclomatic: 1,
            ..ComplexityWalker::default()
        };
        walker.visit_expression(expression);
        self.report_complexity(&walker, anchor, cognitive_anchor);
    }
}

/// Finds `super(...)` calls anywhere in a subtree.
#[derive(Default)]
pub(crate) struct SuperCallScanner {
    pub(crate) spans: Vec<Span>,
}

impl<'a> Visit<'a> for SuperCallScanner {
    fn visit_expression(&mut self, it: &Expression<'a>) {
        if let Expression::CallExpression(call) = it
            && matches!(call.callee, Expression::Super(_))
        {
            self.spans.push(call.span());
        }
        walk_expression(self, it);
    }
}

/// Detects any `this` reference in a subtree.
#[derive(Default)]
pub(crate) struct ThisUseScanner {
    pub(crate) found: Option<Span>,
}

impl<'a> Visit<'a> for ThisUseScanner {
    fn visit_expression(&mut self, it: &Expression<'a>) {
        if let Expression::ThisExpression(this) = it {
            self.found.get_or_insert(this.span());
        }
        walk_expression(self, it);
    }
}

/// Constructor and accessor rules over class bodies (`S3854`, `S6635`,
/// `S4275`) plus object-literal accessors (`S4275`).
pub(crate) struct ClassAccessorCollector<'index> {
    pub(crate) sink: IssueSink<'index>,
}

/// Data-field names declared in one class body: instance property
/// definitions keyed case-insensitively (`S4275` field-existence gate).
fn class_field_names(class: &Class<'_>) -> BTreeSet<String> {
    class
        .body
        .body
        .iter()
        .filter_map(|element| match element {
            ClassElement::PropertyDefinition(definition) if !definition.r#static => {
                property_key_name(&definition.key).map(str::to_ascii_lowercase)
            }
            _ => None,
        })
        .collect()
}

/// Data-property names of one object literal (entries with `init` kind,
/// `S4275` field-existence gate).
fn object_field_names(object: &ObjectExpression<'_>) -> BTreeSet<String> {
    object
        .properties
        .iter()
        .filter_map(|property| match property {
            ObjectPropertyKind::ObjectProperty(inner) if inner.kind == PropertyKind::Init => {
                property_key_name(&inner.key).map(str::to_ascii_lowercase)
            }
            _ => None,
        })
        .collect()
}

/// Whether the accessor name has a matching data field under the reference
/// spelling set: the exact name (case-insensitive) plus `_name`/`name_`.
pub(crate) fn accessor_has_matching_field(name: &str, fields: &BTreeSet<String>) -> bool {
    let lowered = name.to_ascii_lowercase();
    fields.contains(&lowered)
        || fields.contains(&format!("_{lowered}"))
        || fields.contains(&format!("{lowered}_"))
}

/// Whether `used` names the accessor's own field under the reference
/// spelling set (`S4275`): exact, `_`-prefixed, or `_`-suffixed.
pub(crate) fn accessor_names_field(name: &str, used: &str) -> bool {
    let lowered = used.to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    lowered == name || lowered == format!("_{name}") || lowered == format!("{name}_")
}

impl<'a> Visit<'a> for ClassAccessorCollector<'_> {
    fn visit_class(&mut self, it: &Class<'a>) {
        let heritage = it.heritage.is_some();
        let fields = class_field_names(it);
        for element in &it.body.body {
            if let ClassElement::MethodDefinition(method) = element {
                match method.kind {
                    MethodDefinitionKind::Constructor => {
                        self.check_constructor(method, heritage);
                    }
                    MethodDefinitionKind::Get | MethodDefinitionKind::Set => {
                        // Non-public accessors are interface plumbing, not
                        // field contracts (`S4275` reference exemption).
                        if matches!(
                            method.accessibility,
                            Some(TSAccessibility::Private | TSAccessibility::Protected)
                        ) {
                            continue;
                        }
                        self.check_accessor(
                            property_key_name(&method.key),
                            method.key.span(),
                            method.kind == MethodDefinitionKind::Set,
                            method.value.body.as_deref(),
                            &fields,
                        );
                    }
                    MethodDefinitionKind::Method => {}
                }
            }
        }
        walk_class(self, it);
    }

    fn visit_object_expression(&mut self, it: &ObjectExpression<'a>) {
        let fields = object_field_names(it);
        for property in &it.properties {
            if let ObjectPropertyKind::ObjectProperty(inner) = property
                && inner.kind != PropertyKind::Init
                && let Expression::FunctionExpression(function) = &inner.value
                && let Some(body) = function.body.as_deref()
            {
                self.check_accessor(
                    property_key_name(&inner.key),
                    inner.key.span(),
                    inner.kind == PropertyKind::Set,
                    Some(body),
                    &fields,
                );
            }
        }
        walk_object_expression(self, it);
    }
}

/// `S3972` (adjacent sibling `if` statements sharing a line) and `S3973`
/// (unbraced single-statement bodies indented deeper than their head
/// statement).
pub(crate) struct KeywordPlacementCollector<'a, 'index> {
    pub(crate) sink: IssueSink<'index>,
    pub(crate) source: &'a str,
    pub(crate) index: &'index LineIndex<'index>,
}

impl<'a> Visit<'a> for KeywordPlacementCollector<'a, '_> {
    fn visit_statements(&mut self, statements: &ArenaVec<'a, Statement<'a>>) {
        self.check_sibling_ifs(statements);
        walk_statements(self, statements);
    }

    fn visit_if_statement(&mut self, it: &IfStatement<'a>) {
        // An `else if` link is a nested statement, not an unbraced
        // body: the chain's own braces decide its layout (`S3973`).
        if let Some(alternate) = &it.alternate
            && !matches!(alternate, Statement::IfStatement(_))
        {
            self.check_unbraced_indent(it.span(), alternate);
        }
        self.check_unbraced_indent(it.span(), &it.consequent);
        walk_if_statement(self, it);
    }

    fn visit_for_statement(&mut self, it: &ForStatement<'a>) {
        self.check_unbraced_indent(it.span(), &it.body);
        walk_for_statement(self, it);
    }

    fn visit_for_in_statement(&mut self, it: &ForInStatement<'a>) {
        self.check_unbraced_indent(it.span(), &it.body);
        walk_for_in_statement(self, it);
    }

    fn visit_for_of_statement(&mut self, it: &ForOfStatement<'a>) {
        self.check_unbraced_indent(it.span(), &it.body);
        walk_for_of_statement(self, it);
    }

    fn visit_while_statement(&mut self, it: &WhileStatement<'a>) {
        self.check_unbraced_indent(it.span(), &it.body);
        walk_while_statement(self, it);
    }

    fn visit_do_while_statement(&mut self, it: &DoWhileStatement<'a>) {
        self.check_unbraced_indent(it.span(), &it.body);
        walk_do_while_statement(self, it);
    }
}

/// `S4619` (`in` on arrays), `S4634` (immediately-settling promise
/// executors), `S6671` (rejecting literals), and `S4822` (await-less
/// promise calls inside `try` blocks).
pub(crate) struct PromiseFlowCollector<'index> {
    pub(crate) sink: IssueSink<'index>,
    pub(crate) array_bindings: BTreeSet<String>,
}

impl<'a> Visit<'a> for PromiseFlowCollector<'_> {
    fn visit_binary_expression(&mut self, it: &BinaryExpression<'a>) {
        self.check_s4619_binary_expression(it);
        walk_binary_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        self.check_s4634_new_expression(it);
        walk_new_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        self.check_s6671_call_expression(it);
        walk_call_expression(self, it);
    }

    fn visit_try_statement(&mut self, it: &TryStatement<'a>) {
        self.check_s4822_try_statement(it);
        walk_try_statement(self, it);
    }
}

/// One `S1067` expression scope: operators of a conditional tree
/// (logical expressions and ternaries) accumulate per scope; calls, object
/// literals, functions, and JSX elements open a fresh scope so their
/// contents are counted separately, matching the reference scorer.
#[derive(Default)]
pub(crate) struct ExpressionOperatorScope {
    depth: u32,
    operators: u32,
}

/// `S1534`, `S1536`, `S6861`, and `S1067` in one traversal.
pub(crate) struct DuplicationCollector<'index> {
    pub(crate) sink: IssueSink<'index>,
    pub(crate) semantic: Option<&'index Semantic<'index>>,
    pub(crate) function_spans: Vec<Span>,
    /// `S1067` scope stack; the bottom entry is the statement level.
    pub(crate) expr_scopes: Vec<ExpressionOperatorScope>,
}

impl<'a> Visit<'a> for DuplicationCollector<'a> {
    fn enter_node(&mut self, kind: AstKind<'a>) {
        match kind {
            AstKind::LogicalExpression(_) | AstKind::ConditionalExpression(_) => {
                if let Some(scope) = self.expr_scopes.last_mut() {
                    scope.depth += 1;
                    scope.operators += 1;
                }
            }
            AstKind::Function(_)
            | AstKind::ArrowFunctionExpression(_)
            | AstKind::ObjectExpression(_)
            | AstKind::CallExpression(_)
            | AstKind::JSXElement(_) => {
                self.expr_scopes.push(ExpressionOperatorScope::default());
            }
            _ => {}
        }
    }

    fn leave_node(&mut self, kind: AstKind<'a>) {
        match kind {
            AstKind::LogicalExpression(it) => {
                self.close_conditional_like(it.span());
            }
            AstKind::ConditionalExpression(it) => {
                self.close_conditional_like(it.span());
            }
            AstKind::Function(_)
            | AstKind::ArrowFunctionExpression(_)
            | AstKind::ObjectExpression(_)
            | AstKind::CallExpression(_)
            | AstKind::JSXElement(_) => {
                self.expr_scopes.pop();
            }
            _ => {}
        }
    }

    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        self.function_spans.push(it.span());
        walk_function(self, it, flags);
        self.function_spans.pop();
    }

    fn visit_object_expression(&mut self, it: &ObjectExpression<'a>) {
        // `S1534`: duplicated data-property keys (accessor pairs are legal).
        let mut seen: Vec<&str> = Vec::new();
        for property in &it.properties {
            let ObjectPropertyKind::ObjectProperty(inner) = property else {
                continue;
            };
            if inner.kind != PropertyKind::Init
                || inner.kind == PropertyKind::Init && inner.shorthand
            {
                // Shorthand properties cannot collide with their own binding.
                continue;
            }
            let Some(name) = duplicated_key_name(&inner.key) else {
                continue;
            };
            if seen.contains(&name) {
                self.emit_duplicate_key(&format!("\"{name}\""), inner.key.span());
            } else {
                seen.push(name);
            }
        }
        walk_object_expression(self, it);
    }

    fn visit_class(&mut self, it: &Class<'a>) {
        // `S1534`: duplicated class members; getters and setters pair up, so
        // each accessor kind is tracked separately. Static and instance
        // members live in different namespaces, and bodiless TypeScript
        // overload signatures declare one logical member.
        let mut plain: [Vec<&str>; 2] = [Vec::new(), Vec::new()];
        let mut getters: [Vec<&str>; 2] = [Vec::new(), Vec::new()];
        let mut setters: [Vec<&str>; 2] = [Vec::new(), Vec::new()];
        for element in &it.body.body {
            match element {
                ClassElement::MethodDefinition(method) => {
                    if method.value.body.is_none() {
                        continue;
                    }
                    let Some(name) = property_key_name(&method.key) else {
                        continue;
                    };
                    let namespace = usize::from(method.r#static);
                    match method.kind {
                        MethodDefinitionKind::Get => {
                            self.flag_duplicate(&mut getters[namespace], name, method.key.span());
                        }
                        MethodDefinitionKind::Set => {
                            self.flag_duplicate(&mut setters[namespace], name, method.key.span());
                        }
                        _ => self.flag_duplicate(&mut plain[namespace], name, method.key.span()),
                    }
                }
                ClassElement::PropertyDefinition(definition) => {
                    if let Some(name) = property_key_name(&definition.key) {
                        let namespace = usize::from(definition.r#static);
                        self.flag_duplicate(&mut plain[namespace], name, definition.key.span());
                    }
                }
                _ => {}
            }
        }
        walk_class(self, it);
    }

    fn visit_formal_parameters(&mut self, it: &FormalParameters<'a>) {
        self.check_s1536_formal_parameters(
            it,
            self.function_spans
                .last()
                .copied()
                .unwrap_or_else(|| it.span()),
        );
        walk_formal_parameters(self, it);
    }

    fn visit_export_declaration(&mut self, it: &ExportDeclaration<'a>) {
        self.check_s6861_export_declaration(it);
        walk_export_declaration(self, it);
    }

    fn visit_export_named_declaration(&mut self, it: &ExportNamedDeclaration<'a>) {
        self.check_s6861_named_export(it);
        walk_export_named_declaration(self, it);
    }

    fn visit_export_default_declaration(&mut self, it: &ExportDefaultDeclaration<'a>) {
        self.check_s6861_default_export(it);
        walk_export_default_declaration(self, it);
    }
}

impl DuplicationCollector<'_> {
    /// `S1067`: closes one conditional-like node; at the outermost level of
    /// the current scope the accumulated operator count is reported once.
    fn close_conditional_like(&mut self, span: Span) {
        let Some(scope) = self.expr_scopes.last_mut() else {
            return;
        };
        scope.depth = scope.depth.saturating_sub(1);
        if scope.depth == 0 {
            let operators = scope.operators;
            scope.operators = 0;
            self.report_condition_operators(operators, span);
        }
    }

    fn flag_duplicate<'name>(&mut self, seen: &mut Vec<&'name str>, name: &'name str, span: Span) {
        if seen.contains(&name) {
            self.emit_duplicate_key(&format!("\"{name}\""), span);
        } else {
            seen.push(name);
        }
    }
}

fn function_params_shadow_arguments(params: &FormalParameters<'_>) -> bool {
    params
        .items
        .iter()
        .any(|item| binding_identifier_name(&item.pattern) == Some("arguments"))
}

impl<'a> Visit<'a> for EsIdiomCollector<'a> {
    fn visit_program(&mut self, it: &oxc_ast::ast::Program<'a>) {
        self.scan_swap_triples(&it.body);
        walk_program(self, it);
    }

    fn visit_block_statement(&mut self, it: &BlockStatement<'a>) {
        self.scan_swap_triples(&it.body);
        walk_block_statement(self, it);
    }

    fn visit_function_body(&mut self, it: &FunctionBody<'a>) {
        self.scan_swap_triples(&it.statements);
        walk_function_body(self, it);
    }

    fn visit_expression(&mut self, it: &Expression<'a>) {
        if let Expression::FunctionExpression(function) = it {
            let shadowed = function_params_shadow_arguments(&function.params);
            self.arguments_shadowed.push(shadowed);
            walk_expression(self, it);
            self.arguments_shadowed.pop();
        } else {
            walk_expression(self, it);
        }
    }

    fn visit_declaration(&mut self, it: &Declaration<'a>) {
        if let Declaration::FunctionDeclaration(function) = it {
            let shadowed = function_params_shadow_arguments(&function.params);
            self.arguments_shadowed.push(shadowed);
            walk_declaration(self, it);
            self.arguments_shadowed.pop();
        } else {
            walk_declaration(self, it);
        }
    }

    fn visit_method_definition(&mut self, it: &MethodDefinition<'a>) {
        let shadowed = function_params_shadow_arguments(&it.value.params);
        self.arguments_shadowed.push(shadowed);
        walk_method_definition(self, it);
        self.arguments_shadowed.pop();
    }

    fn visit_static_block(&mut self, it: &StaticBlock<'a>) {
        self.arguments_shadowed.push(false);
        walk_static_block(self, it);
        self.arguments_shadowed.pop();
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        let shadowed = function_params_shadow_arguments(&it.params);
        self.arguments_shadowed.push(shadowed);
        walk_arrow_function_expression(self, it);
        self.arguments_shadowed.pop();
    }

    fn visit_identifier_reference(&mut self, it: &oxc_ast::ast::IdentifierReference<'a>) {
        self.check_s3513_identifier_reference(it);
    }

    fn visit_object_expression(&mut self, it: &ObjectExpression<'a>) {
        self.check_s3498_s3499_object_expression(it);
        walk_object_expression(self, it);
    }

    fn visit_conditional_expression(&mut self, it: &ConditionalExpression<'a>) {
        self.check_s3358_conditional_expression(it);
        walk_conditional_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        self.check_s3523_new_expression(it);
        walk_new_expression(self, it);
    }

    fn visit_member_expression(&mut self, it: &MemberExpression<'a>) {
        walk_member_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        walk_call_expression(self, it);
    }

    fn visit_logical_expression(&mut self, it: &LogicalExpression<'a>) {
        self.check_s6582_logical_expression(it);
        walk_logical_expression(self, it);
    }
}
