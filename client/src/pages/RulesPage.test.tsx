import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { RulesPage } from './RulesPage';

vi.mock('../lib/hooks', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/hooks')>();
  return {
  ...actual,
  useApi: () => ({
    loading: false,
    error: undefined,
    data: {
      items: [
        {
          id: 'CS1001',
          name: 'SQL Injection',
          category: 'injection',
          categoryLabel: 'Injection',
          severity: 'high',
          confidence: 'high',
          cwe: 'CWE-89',
          owasp: null,
          description: 'SQL injection vulnerability',
          impact: 'Database compromise',
          remediation: 'Use parameterized queries',
          references: [],
          scope: 'file',
          languages: ['javascript'],
          fixExample: null,
          openFindings: 2,
        },
        {
          id: 'CS1002',
          name: 'Weak Authentication',
          category: 'authentication',
          categoryLabel: 'Authentication',
          severity: 'medium',
          confidence: 'medium',
          cwe: 'CWE-287',
          owasp: null,
          description: 'Weak authentication configuration',
          impact: 'Unauthorized access',
          remediation: 'Strengthen authentication',
          references: [],
          scope: 'file',
          languages: ['javascript'],
          fixExample: null,
          openFindings: 1,
        },
      ],
      categories: [],
    },
    refetch: vi.fn(),
  }),
  };
});

describe('RulesPage URL parameter', () => {
  it('uses the rule query parameter to filter rules', () => {
    render(
      <MemoryRouter initialEntries={['/rules?rule=CS1001']}>
        <RulesPage />
      </MemoryRouter>,
    );

    const searchInput = screen.getByRole('textbox', {
      name: /search detection rules/i,
    });

    expect(searchInput).toHaveValue('CS1001');
    expect(screen.getByText('SQL Injection')).toBeInTheDocument();
    expect(screen.queryByText('Weak Authentication')).not.toBeInTheDocument();
  });
});
