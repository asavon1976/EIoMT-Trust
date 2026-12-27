"""Independent deterministic expected-decision model for the finite projection."""
class FiniteAuthorizationPolicy:
    """Independent deterministic expected-decision specification for the finite domain."""
    def decision(self,state):
        a,r,l,c,m,t=state.as_tuple()
        if a=='TRUE' and r=='AUTHORIZED':
            if c=='EMERGENCY' and t=='HIGH': return 'PERMIT'
            if c=='NORMAL' and l=='AUTHORIZED':
                if m=='STANDARD' and t in ('MEDIUM','HIGH'): return 'PERMIT'
                if m=='CRITICAL' and t=='HIGH': return 'PERMIT'
        if a=='FALSE' or r=='UNAUTHORIZED' or t=='LOW': return 'DENY'
        if m=='CRITICAL' and t=='MEDIUM': return 'DENY'
        if c=='NORMAL' and l=='UNAUTHORIZED': return 'DENY'
        if c=='EMERGENCY' and t=='MEDIUM': return 'DENY'
        return 'UNDETERMINED'
